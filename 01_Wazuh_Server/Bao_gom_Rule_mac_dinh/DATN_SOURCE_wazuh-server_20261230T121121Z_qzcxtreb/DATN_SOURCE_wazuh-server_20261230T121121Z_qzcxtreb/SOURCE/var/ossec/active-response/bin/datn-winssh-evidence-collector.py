#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import types
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/var/ossec/datn-evidence")
AGENT_ID = "001"
RULE_ID = "100103"
MAX_INPUT = 4 * 1024 * 1024
ALERT_ID_RE = re.compile(r"^[0-9]{6,20}\.[0-9]{1,20}$")



HMAC_MODULE = Path(
    "/opt/datn/datn-evidence-hmac/datn_evidence_hmac_v1.py"
)

HMAC_KEY = Path(
    "/etc/datn-evidence-hmac/key-k01.bin"
)

HMAC_MODULE_SHA256 = "f9578f08ea61dd99e7a55713336a991269d401770957aed0c46d1336e8759687"

def seal_evidence(case_dir, case_id):
    parent = HMAC_MODULE.parent.lstat()

    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != 0
        or stat.S_IMODE(parent.st_mode) != 0o700
    ):
        raise ValueError("UNSAFE_HMAC_MODULE_DIRECTORY")

    fd = os.open(
        HMAC_MODULE,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())

        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid != 0
            or s.st_nlink != 1
            or stat.S_IMODE(s.st_mode) != 0o600
            or not 0 < s.st_size <= 1048576
        ):
            raise ValueError("UNSAFE_HMAC_MODULE_FILE")

        raw = f.read(1048577)

    if hashlib.sha256(raw).hexdigest() != HMAC_MODULE_SHA256:
        raise ValueError("HMAC_MODULE_HASH_MISMATCH")

    hmac_module = types.ModuleType("datn_evidence_hmac")
    hmac_module.__file__ = str(HMAC_MODULE)

    exec(
        compile(raw, str(HMAC_MODULE), "exec"),
        hmac_module.__dict__
    )

    hmac_module.seal_case(
        case_dir, case_id, HMAC_KEY
    )


def write_exclusive(path, content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    line = sys.stdin.buffer.readline(MAX_INPUT + 1)

    if not line or len(line) > MAX_INPUT:
        raise ValueError("MISSING_OR_OVERSIZE_AR_MESSAGE")

    message = json.loads(line)

    if not isinstance(message, dict):
        raise ValueError("INVALID_AR_MESSAGE")

    if message.get("command") != "add":
        print("STATUS=IGNORED_COMMAND")
        return

    parameters = message.get("parameters")

    if not isinstance(parameters, dict):
        raise ValueError("INVALID_AR_PARAMETERS")

    alert = parameters.get("alert")

    if not isinstance(alert, dict):
        raise ValueError("INVALID_AR_ALERT")

    agent = alert.get("agent")
    rule = alert.get("rule")

    if not isinstance(agent, dict) or not isinstance(rule, dict):
        raise ValueError("INVALID_ALERT_METADATA")

    if (
        str(agent.get("id")) != AGENT_ID
        or str(rule.get("id")) != RULE_ID
    ):
        print("STATUS=IGNORED_SCOPE")
        return

    aid = str(alert.get("id", ""))

    if not ALERT_ID_RE.fullmatch(aid):
        raise ValueError("INVALID_ALERT_ID")

    root_stat = BASE.lstat()

    if (
        not stat.S_ISDIR(root_stat.st_mode)
        or root_stat.st_mode & 0o022
    ):
        raise RuntimeError("UNSAFE_EVIDENCE_ROOT")

    case_id = "KB13_WINSSH_" + aid.replace(".", "_")
    final = BASE / case_id

    if final.exists() or final.is_symlink():
        print("STATUS=ALREADY_COLLECTED")
        print("CASE_ID=" + case_id)
        return

    old_umask = os.umask(0o077)
    stage = None

    try:
        stage = Path(tempfile.mkdtemp(
            prefix=".winssh-stage-",
            dir=str(BASE)
        ))

        alert_bytes = (
            json.dumps(
                alert,
                ensure_ascii=False,
                sort_keys=True,
                indent=2
            ) + "\n"
        ).encode("utf-8")

        if len(alert_bytes) > MAX_INPUT:
            raise ValueError("ALERT_TOO_LARGE")

        evidence_hash = hashlib.sha256(alert_bytes).hexdigest()

        write_exclusive(stage / "alert.json", alert_bytes)

        manifest = {
            "case_id": case_id,
            "collected_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "agent_id": AGENT_ID,
            "rule_id": RULE_ID,
            "alert_id": aid,
            "source": "Wazuh Active Response - Windows SSH",
            "evidence": {
                "filename": "alert.json",
                "sha256": evidence_hash,
                "size_bytes": len(alert_bytes)
            },
            "hash_algorithm": "SHA-256"
        }

        manifest_bytes = (
            json.dumps(
                manifest,
                ensure_ascii=False,
                sort_keys=True,
                indent=2
            ) + "\n"
        ).encode("utf-8")

        write_exclusive(stage / "manifest.json", manifest_bytes)
        seal_evidence(stage, case_id)

        if final.exists() or final.is_symlink():
            print("STATUS=ALREADY_COLLECTED")
            return

        # Publish the complete evidence package atomically.
        os.rename(stage, final)
        stage = None

        directory_fd = os.open(
            BASE,
            os.O_RDONLY | os.O_DIRECTORY
        )

        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

        print("STATUS=COLLECTED")
        print("CASE_ID=" + case_id)
        print("ALERT_SHA256=" + evidence_hash)

    finally:
        if stage is not None and stage.exists():
            shutil.rmtree(stage)

        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            "STATUS=ERROR:" + type(exc).__name__,
            file=sys.stderr
        )
        sys.exit(1)
