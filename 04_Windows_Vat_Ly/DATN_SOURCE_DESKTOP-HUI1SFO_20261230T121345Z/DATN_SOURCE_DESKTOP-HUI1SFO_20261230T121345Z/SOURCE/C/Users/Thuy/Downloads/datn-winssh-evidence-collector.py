#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/var/ossec/datn-evidence")
AGENT_ID = "001"
RULE_ID = "100103"
MAX_INPUT = 4 * 1024 * 1024
ALERT_ID_RE = re.compile(r"^[0-9]{6,20}\.[0-9]{1,20}$")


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
