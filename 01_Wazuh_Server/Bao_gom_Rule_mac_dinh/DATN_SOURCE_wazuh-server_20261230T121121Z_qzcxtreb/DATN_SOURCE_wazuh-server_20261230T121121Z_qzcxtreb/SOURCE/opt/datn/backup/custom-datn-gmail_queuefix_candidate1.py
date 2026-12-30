#!/usr/bin/env python3

import json
import hashlib
import fcntl
import os
import re
import stat
import pwd
import grp
import smtplib
import ssl
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path


STATE_PATH = Path(
    "/var/ossec/var/datn-gmail/evidence-alert-state.json"
)
LOCK_PATH = Path(
    "/var/ossec/var/datn-gmail/evidence-alert-state.lock"
)


def evidence_fingerprint(data):
    fields = {
        "case_id": data.get("case_id"),
        "reason": data.get("reason"),
        "actual_sha256": data.get("actual_sha256"),
        "actual_size": data.get("actual_size"),
    }

    raw = json.dumps(
        fields, sort_keys=True, ensure_ascii=False
    ).encode("utf-8")

    return hashlib.sha256(raw).hexdigest()


def send_with_dedup(config, alert):
    data = alert.get("data", {})
    case_id = data.get("case_id")

    if not isinstance(case_id, str) or not case_id:
        raise ValueError("Missing case_id")

    if data.get("result") != "FAIL":
        print("IGNORED: Verification result is not FAIL")
        return

    fingerprint = evidence_fingerprint(data)

    with LOCK_PATH.open("a+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        state = json.loads(
            STATE_PATH.read_text(encoding="utf-8")
        )

        if not isinstance(state, dict):
            raise ValueError("Invalid state JSON")

        if state.get(case_id) == fingerprint:
            print("DEDUP: DUPLICATE - Email skipped")
            return

        send_email(config, alert)

        state[case_id] = fingerprint

        temp_path = STATE_PATH.with_name(
            STATE_PATH.name + "." + str(os.getpid()) + ".tmp"
        )

        try:
            with temp_path.open("x", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o660)
                json.dump(state, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())

            os.replace(temp_path, STATE_PATH)
        finally:
            temp_path.unlink(missing_ok=True)

        print("DEDUP: NEW - Email sent and state saved")


CONFIG_PATH = Path("/etc/datn/gmail.env")
ALLOWED_RULES = {"100103", "100410", "100411", "100412", "100420", "100421"}


def load_config():
    config = {}

    for line in CONFIG_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        config[key.strip()] = value.strip().strip('"').strip("'")

    required = (
        "SMTP_HOST",
        "SMTP_PORT",
        "SMTP_USER",
        "SMTP_TO",
        "SMTP_APP_PASSWORD",
    )

    for key in required:
        if not config.get(key):
            raise ValueError(f"Missing configuration: {key}")

    return config


def send_email(config, alert):
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    syscheck = alert.get("syscheck", {})

    rule_id = str(rule.get("id", ""))
    description = rule.get("description", "Unknown")
    agent = alert.get("agent", {})

    msg = EmailMessage()

    msg["From"] = config["SMTP_USER"]
    msg["To"] = config["SMTP_TO"]
    msg["Subject"] = (
        f"[DATN][CRITICAL] Wazuh Alert - Rule {rule_id}"
    )

    body = f"""DATN - AUTOMATED SECURITY ALERT

Timestamp (UTC): {datetime.now(timezone.utc).isoformat()}
Rule ID: {rule_id}
Rule Level: {rule.get('level', 'N/A')}
Description: {description}

Agent: {agent.get('name', 'N/A')}
Agent ID: {agent.get('id', 'N/A')}

Case ID: {data.get('case_id', 'N/A')}
Verification Result: {data.get('result', 'N/A')}
Reason: {data.get('reason', 'N/A')}

Evidence Path: {data.get('evidence_path', 'N/A')}
Expected SHA-256: {data.get('expected_sha256', 'N/A')}
Actual SHA-256: {data.get('actual_sha256', 'N/A')}
Expected Size: {data.get('expected_size', 'N/A')} bytes
Actual Size: {data.get('actual_size', 'N/A')} bytes

File: {syscheck.get('path', 'N/A')}
File Event: {syscheck.get('event', 'N/A')}

Source: Wazuh Security Monitoring
Project: DATN - Evidence Integrity
"""

    msg.set_content(body)

    host = config["SMTP_HOST"]
    port = int(config["SMTP_PORT"])

    if port == 465:
        with smtplib.SMTP_SSL(
            host,
            port,
            timeout=20,
            context=ssl.create_default_context()
        ) as smtp:
            smtp.login(
                config["SMTP_USER"],
                config["SMTP_APP_PASSWORD"]
            )
            smtp.send_message(msg)

    elif port == 587:
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(
                config["SMTP_USER"],
                config["SMTP_APP_PASSWORD"]
            )
            smtp.send_message(msg)

    else:
        raise ValueError("Unsupported SMTP port")



PRIVACY_QUEUE = Path("/var/lib/datn-privacy-attachment/requests")


def enqueue_privacy_request(alert):
    alert_id = alert.get("id")

    if (
        not isinstance(alert_id, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+", alert_id)
    ):
        raise ValueError("INVALID_PRIVACY_ALERT_ID")

    uid = pwd.getpwnam("wazuh").pw_uid
    gid = grp.getgrnam("wazuh").gr_gid

    dirfd = os.open(
        PRIVACY_QUEUE,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    )

    filename = alert_id + ".json"
    payload = (
        json.dumps(
            {"alert_id": alert_id},
            separators=(",", ":")
        ) + "\n"
    ).encode("utf-8")

    try:
        directory = os.fstat(dirfd)

        if (
            not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != 0
            or directory.st_gid != gid
            or stat.S_IMODE(directory.st_mode) != 0o1770
        ):
            raise ValueError("UNTRUSTED_PRIVACY_QUEUE")

        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | os.O_NOFOLLOW | os.O_NONBLOCK
        )

        try:
            fd = os.open(
                filename, flags, 0o600, dir_fd=dirfd
            )
        except FileExistsError:
            existing = os.open(
                filename,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=dirfd
            )
            try:
                info = os.fstat(existing)

                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != uid
                    or info.st_gid != gid
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                    or info.st_size > 1024
                ):
                    raise ValueError("UNTRUSTED_EXISTING_REQUEST")

                current = os.read(existing, 1025)

                if current != payload:
                    raise ValueError("REQUEST_CONTENT_COLLISION")

                print("PRIVACY_REQUEST_ALREADY_QUEUED=YES")
                return
            finally:
                os.close(existing)

        try:
            if os.geteuid() == 0:
                os.fchown(fd, uid, gid)
            elif os.geteuid() != uid:
                raise ValueError("UNEXPECTED_INTEGRATION_USER")

            os.fchmod(fd, 0o600)

            info = os.fstat(fd)

            if (
                info.st_uid != uid
                or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise ValueError("REQUEST_METADATA_INVALID")

            offset = 0

            while offset < len(payload):
                written = os.write(fd, payload[offset:])
                if written <= 0:
                    raise OSError("REQUEST_SHORT_WRITE")
                offset += written

            os.fsync(fd)

        except Exception:
            os.close(fd)
            os.unlink(filename, dir_fd=dirfd)
            raise
        else:
            os.close(fd)

        os.fsync(dirfd)

        print("PRIVACY_REQUEST_CREATED=PASS")
        print("ALERT_ID=", alert_id)
        print("REQUEST_FILE=", filename)

    finally:
        os.close(dirfd)


def main():
    if len(sys.argv) < 2:
        raise ValueError("Missing Wazuh alert file argument")

    alert_path = Path(sys.argv[1])

    alert = json.loads(
        alert_path.read_text(encoding="utf-8")
    )

    rule_id = str(alert.get("rule", {}).get("id", ""))

    if rule_id not in ALLOWED_RULES:
        print("IGNORED: Rule outside Gmail notification scope")
        return

    if rule_id in {"100420", "100421"}:
        enqueue_privacy_request(alert)
        print("PRIVACY_EMAIL_DEFERRED_TO_WORKER=YES")
        print("EMAIL_SENT=NO")
        return

    config = load_config()

    if rule_id == "100412":
        send_with_dedup(config, alert)
    else:
        send_email(config, alert)
        print(f"EMAIL SENT: Rule {rule_id}")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            f"GMAIL INTEGRATION ERROR: {type(error).__name__}: {error}",
            file=sys.stderr
        )
        sys.exit(1)
