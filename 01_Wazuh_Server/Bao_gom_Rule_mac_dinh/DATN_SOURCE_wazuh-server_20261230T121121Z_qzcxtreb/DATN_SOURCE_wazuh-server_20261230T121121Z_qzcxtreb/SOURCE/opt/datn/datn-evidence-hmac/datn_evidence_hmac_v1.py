import os
import re
import stat
import json
import hmac
import hashlib

from pathlib import Path
from contextlib import contextmanager

KEY_ID = "datn-evidence-k01"

DEFAULT_KEY = Path(
    "/etc/datn-evidence-hmac/key-k01.bin"
)

SCHEMA = "datn-evidence-hmac-v1"
DOMAIN = b"DATN-EVIDENCE-MANIFEST-V1\x00"

MAX_MANIFEST = 1024 * 1024
MAX_EVIDENCE = 16 * 1024 * 1024
MAX_SIDECAR = 4096

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
CASE_RE = re.compile(r"^KB13_[A-Za-z0-9_]{1,160}$")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def strict_load(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("DUPLICATE_JSON_KEY")
            result[k] = v
        return result

    def invalid(value):
        raise ValueError("INVALID_JSON_CONSTANT")

    return json.loads(
        raw,
        object_pairs_hook=pairs,
        parse_constant=invalid
    )

@contextmanager
def private_directory(path):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    try:
        s = os.fstat(fd)

        if (
            s.st_uid != 0
            or stat.S_IMODE(s.st_mode) != 0o700
        ):
            raise ValueError("UNSAFE_PRIVATE_DIRECTORY")

        yield fd
    finally:
        os.close(fd)

def read_regular(fd, name, limit, private=False):
    f = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        dir_fd=fd
    )

    with os.fdopen(f, "rb") as stream:
        s = os.fstat(stream.fileno())

        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid != 0
            or s.st_nlink != 1
            or s.st_mode & 0o022
            or not 0 < s.st_size <= limit
        ):
            raise ValueError("UNSAFE_INPUT_FILE")

        if private and stat.S_IMODE(s.st_mode) != 0o600:
            raise ValueError("UNSAFE_PRIVATE_FILE_MODE")

        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())

        if (
            len(raw) != s.st_size
            or s.st_mtime_ns != after.st_mtime_ns
            or s.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError("INPUT_CHANGED_DURING_READ")

        return raw

def read_key(path):
    path = Path(path)

    with private_directory(path.parent) as fd:
        key = read_regular(
            fd, path.name, 32, private=True
        )

    if len(key) != 32:
        raise ValueError("INVALID_KEY_LENGTH")

    return key

def manifest_metadata(raw, case_id):
    d = strict_load(raw)

    if not isinstance(d, dict):
        raise ValueError("INVALID_MANIFEST")

    if d.get("case_id") != case_id:
        raise ValueError("MANIFEST_CASE_MISMATCH")

    if d.get("hash_algorithm") != "SHA-256":
        raise ValueError("INVALID_HASH_ALGORITHM")

    e = d.get("evidence")

    if not isinstance(e, dict):
        raise ValueError("INVALID_EVIDENCE_METADATA")

    if e.get("filename") != "alert.json":
        raise ValueError("INVALID_EVIDENCE_FILENAME")

    digest = e.get("sha256")
    size = e.get("size_bytes")

    if not isinstance(digest, str) or not HASH_RE.fullmatch(digest):
        raise ValueError("INVALID_EVIDENCE_HASH")

    if type(size) is not int or not 0 < size <= MAX_EVIDENCE:
        raise ValueError("INVALID_EVIDENCE_SIZE")

    return digest, size

def calculate_hmac(key, case_id, manifest_raw):
    if not CASE_RE.fullmatch(case_id):
        raise ValueError("INVALID_CASE_ID")

    message = (
        DOMAIN
        + KEY_ID.encode("ascii") + b"\x00"
        + case_id.encode("ascii") + b"\x00"
        + manifest_raw
    )

    return hmac.new(
        key, message, hashlib.sha256
    ).hexdigest()

def seal_case(case_dir, case_id, key_path=DEFAULT_KEY):
    key = read_key(key_path)

    with private_directory(case_dir) as directory:
        raw = read_regular(
            directory, "manifest.json", MAX_MANIFEST
        )

        expected_hash, expected_size = manifest_metadata(
            raw, case_id
        )

        actual = read_regular(
            directory, "alert.json", MAX_EVIDENCE
        )

        if (
            sha(actual) != expected_hash
            or len(actual) != expected_size
        ):
            raise ValueError("EVIDENCE_MISMATCH_BEFORE_SEAL")

        sidecar = {
            "schema": SCHEMA,
            "algorithm": "HMAC-SHA256",
            "key_id": KEY_ID,
            "case_id": case_id,
            "manifest_sha256": sha(raw),
            "hmac_sha256": calculate_hmac(
                key, case_id, raw
            )
        }

        fd = os.open(
            "manifest.hmac.json",
            os.O_WRONLY | os.O_CREAT
            | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory
        )

        with os.fdopen(fd, "wb") as f:
            f.write(
                (json.dumps(
                    sidecar, sort_keys=True, indent=2
                ) + "\n").encode("utf-8")
            )
            f.flush()
            os.fsync(f.fileno())

        os.fsync(directory)

    return sidecar

def verify_case(case_dir, case_id, key_path=DEFAULT_KEY):
    result = {
        "result": "ERROR",
        "hmac_status": "NOT_VERIFIED",
        "evidence_status": "NOT_VERIFIED",
        "reason_code": None,
        "manifest_sha256": None,
        "expected_sha256": None,
        "actual_sha256": None,
        "expected_size": None,
        "actual_size": None
    }

    def finish(status, reason, hmac_status=None):
        result["result"] = status
        result["reason_code"] = reason

        if hmac_status is not None:
            result["hmac_status"] = hmac_status

        return result

    try:
        if not CASE_RE.fullmatch(case_id):
            return finish("ERROR", "INVALID_CASE_ID")

        with private_directory(case_dir) as directory:

            try:
                sidecar_raw = read_regular(
                    directory, "manifest.hmac.json",
                    MAX_SIDECAR, private=True
                )
            except FileNotFoundError:
                return finish(
                    "ERROR", "HMAC_MISSING", "MISSING"
                )

            sidecar = strict_load(sidecar_raw)

            required = {
                "schema", "algorithm", "key_id",
                "case_id", "manifest_sha256",
                "hmac_sha256"
            }

            if not isinstance(sidecar, dict):
                return finish("ERROR", "SIDECAR_INVALID")

            if (
                set(sidecar) != required
                or sidecar["schema"] != SCHEMA
                or sidecar["algorithm"] != "HMAC-SHA256"
                or sidecar["key_id"] != KEY_ID
                or not isinstance(sidecar["manifest_sha256"], str)
                or not HASH_RE.fullmatch(sidecar["manifest_sha256"])
                or not isinstance(sidecar["hmac_sha256"], str)
                or not HASH_RE.fullmatch(sidecar["hmac_sha256"])
            ):
                return finish("ERROR", "SIDECAR_INVALID")

            if sidecar["case_id"] != case_id:
                return finish(
                    "FAIL", "HMAC_CASE_MISMATCH", "MISMATCH"
                )

            try:
                key = read_key(key_path)
            except Exception:
                return finish(
                    "ERROR", "KEY_UNAVAILABLE_OR_UNSAFE"
                )

            raw = read_regular(
                directory, "manifest.json", MAX_MANIFEST
            )

            result["manifest_sha256"] = sha(raw)

            expected_tag = calculate_hmac(
                key, case_id, raw
            )

            if (
                not hmac.compare_digest(
                    expected_tag, sidecar["hmac_sha256"]
                )
                or result["manifest_sha256"] != sidecar["manifest_sha256"]
            ):
                return finish(
                    "FAIL", "HMAC_MISMATCH", "MISMATCH"
                )

            result["hmac_status"] = "MATCH"

            expected_hash, expected_size = manifest_metadata(
                raw, case_id
            )

            actual = read_regular(
                directory, "alert.json", MAX_EVIDENCE
            )

            result.update({
                "expected_sha256": expected_hash,
                "actual_sha256": sha(actual),
                "expected_size": expected_size,
                "actual_size": len(actual)
            })

            if (
                result["actual_sha256"] != expected_hash
                or len(actual) != expected_size
            ):
                result["evidence_status"] = "MISMATCH"

                return finish(
                    "FAIL", "EVIDENCE_MISMATCH"
                )

            result["evidence_status"] = "MATCH"

            return finish(
                "PASS", "HMAC_AND_EVIDENCE_MATCH"
            )

    except Exception:
        return finish("ERROR", "VERIFICATION_INPUT_ERROR")
