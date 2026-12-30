
import os
import sys
import json
import stat
import fcntl
import socket
import hashlib
import types
import tempfile
from pathlib import Path
from contextlib import contextmanager

SCHEMA = "datn-verification-runtime-v1"

VERIFIER = Path("/opt/datn/datn-evidence-verifier.py")
MODULE = Path(
    "/opt/datn/datn-evidence-verifier-v5/"
    "datn_verification_transitions_v1.py"
)

VERIFIER_HASH = 'c233b7f423c3383bf74b93f89e1c9699cd1a24f6ba3e5f98a684b08e97a5a54e'

MODULE_HASH = "ad1e66085c3a4fdc1148c5364d831e47c45a440b7c7400403efef5eba0746be4"

def load_pinned(path, expected, name):
    raw = path.read_bytes()

    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("PINNED_MODULE_MISMATCH")

    program = types.ModuleType(name)
    program.__file__ = str(path)
    sys.modules[name] = program

    exec(compile(raw, str(path), "exec"), program.__dict__)
    return program

def encode_rows(rows):
    return "".join(
        json.dumps(
            row, ensure_ascii=True, allow_nan=False
        ) + "\n"
        for row in rows
    )

def check_directory(path):
    s = path.lstat()

    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid != 0
        or s.st_mode & 0o022
    ):
        raise ValueError("UNSAFE_DIRECTORY")

def open_safe(path, flags):
    check_directory(path.parent)

    fd = os.open(
        path,
        flags | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600
    )

    try:
        s = os.fstat(fd)
        current = path.lstat()

        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid != 0
            or s.st_nlink != 1
            or s.st_mode & 0o022
            or (s.st_dev, s.st_ino) !=
               (current.st_dev, current.st_ino)
        ):
            raise ValueError("UNSAFE_FILE")

        return fd

    except Exception:
        os.close(fd)
        raise

class Runtime:
    def __init__(self, state, history, events, calculate):
        self.state = Path(state)
        self.paths = {
            "history": Path(history),
            "events": Path(events)
        }
        self.calculate = calculate

    @contextmanager
    def locked(self):
        fd = open_safe(
            self.state.parent / ".lock",
            os.O_RDWR | os.O_CREAT
        )

        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def save(self, state):
        check_directory(self.state.parent)

        fd, name = tempfile.mkstemp(
            prefix=".state-",
            dir=self.state.parent
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state, f, allow_nan=False)
                f.flush()
                os.fsync(f.fileno())

            os.replace(name, self.state)

            dfd = os.open(
                self.state.parent,
                os.O_RDONLY | os.O_DIRECTORY
            )

            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)

        finally:
            if os.path.exists(name):
                os.unlink(name)

    def read(self):
        fd = open_safe(self.state, os.O_RDONLY)

        with os.fdopen(fd, "r", encoding="utf-8") as f:
            if stat.S_IMODE(os.fstat(f.fileno()).st_mode) != 0o600:
                raise ValueError("UNSAFE_STATE_MODE")

            state = json.load(f)

        if (
            state.get("schema") != SCHEMA
            or not isinstance(state.get("cases"), dict)
            or not isinstance(state.get("generation"), int)
            or "pending" not in state
        ):
            raise ValueError("INVALID_STATE")

        return state

    def initialize(self, cases):
        if self.state.exists() or self.state.is_symlink():
            raise ValueError("STATE_ALREADY_EXISTS")

        for path in self.paths.values():
            fd = open_safe(path, os.O_RDONLY)
            os.close(fd)

        self.save({
            "schema": SCHEMA,
            "generation": 0,
            "cases": cases,
            "pending": None
        })

    def stream(self, name, payload):
        fd = open_safe(self.paths[name], os.O_RDONLY)

        try:
            s = os.fstat(fd)

            return {
                "name": name,
                "device": s.st_dev,
                "inode": s.st_ino,
                "offset": s.st_size,
                "payload": payload,
                "sha256": hashlib.sha256(
                    payload.encode("utf-8")
                ).hexdigest()
            }

        finally:
            os.close(fd)

    def prepare(self, rows):
        state = self.read()

        if state["pending"] is not None:
            raise ValueError("PENDING_RECOVERY_REQUIRED")

        cases, events = self.calculate(state["cases"], rows)

        streams = [
            self.stream("history", encode_rows(rows))
        ]

        if events:
            streams.append(
                self.stream("events", encode_rows(events))
            )

        state["cases"] = cases
        state["generation"] += 1
        state["pending"] = streams

        # Persist transaction before publishing either log.
        self.save(state)

        return events

    def append_stream(self, entry):
        name = entry["name"]
        payload = entry["payload"].encode("utf-8")

        if hashlib.sha256(payload).hexdigest() != entry["sha256"]:
            raise ValueError("PENDING_PAYLOAD_MISMATCH")

        offset = entry["offset"]

        if not isinstance(offset, int) or offset < 0:
            raise ValueError("INVALID_PENDING_OFFSET")

        fd = open_safe(
            self.paths[name],
            os.O_RDWR | os.O_APPEND
        )

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

            s = os.fstat(fd)

            if (s.st_dev, s.st_ino) != (
                entry["device"], entry["inode"]
            ):
                raise ValueError("PENDING_STREAM_REPLACED")

            already = s.st_size - offset

            if already < 0 or already > len(payload):
                raise ValueError("PENDING_STREAM_SIZE_MISMATCH")

            prefix = os.pread(fd, already, offset)

            if prefix != payload[:already]:
                raise ValueError("PENDING_STREAM_CONTENT_MISMATCH")

            view = memoryview(payload[already:])

            while view:
                n = os.write(fd, view)

                if n <= 0:
                    raise OSError("SHORT_LOG_WRITE")

                view = view[n:]

            os.fsync(fd)

        finally:
            os.close(fd)

    def recover(self):
        state = self.read()
        pending = state["pending"]

        if pending is None:
            return

        names = [entry["name"] for entry in pending]

        if names not in (
            ["history"],
            ["history", "events"]
        ):
            raise ValueError("INVALID_PENDING_STREAMS")

        for entry in pending:
            self.append_stream(entry)

        state["pending"] = None
        self.save(state)

    def cycle(self, collect):
        with self.locked():
            self.recover()
            rows = collect()
            events = self.prepare(rows)
            self.recover()

        return rows, events

def main():
    if (
        os.geteuid() != 0
        or socket.gethostname().split(".")[0] != "wazuh-server"
    ):
        raise SystemExit("ABORT=WRONG_MACHINE_OR_USER")

    os.umask(0o077)

    try:
        verifier = load_pinned(
            VERIFIER, VERIFIER_HASH, "datn_verifier_v4_p04"
        )

        detector = load_pinned(
            MODULE, MODULE_HASH, "datn_transition_p04"
        )

        rt = Runtime(
            "/var/lib/datn-evidence-verifier/state.json",
            "/var/log/datn-evidence/verification-history.jsonl",
            "/var/log/datn-evidence/verification-events.jsonl",
            detector.calculate
        )

        rows, events = rt.cycle(
            lambda: verifier.collect(verifier.ROOT, verifier.RELEASE)
        )

        print(json.dumps({
            "component": "DATN_VERIFICATION_RUNTIME_V1",
            "checked": len(rows),
            "events": len(events),
            "pass": sum(r["result"] == "PASS" for r in rows),
            "fail": sum(r["result"] == "FAIL" for r in rows),
            "error": sum(r["result"] == "ERROR" for r in rows)
        }), flush=True)

        return 2 if any(
            r["case_id"].startswith("KB13_SYSTEM_")
            and r["result"] == "ERROR"
            for r in rows
        ) else 0

    except Exception as exc:
        print(
            "DATN_RUNTIME_ERROR=" + type(exc).__name__,
            file=sys.stderr,
            flush=True
        )
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
