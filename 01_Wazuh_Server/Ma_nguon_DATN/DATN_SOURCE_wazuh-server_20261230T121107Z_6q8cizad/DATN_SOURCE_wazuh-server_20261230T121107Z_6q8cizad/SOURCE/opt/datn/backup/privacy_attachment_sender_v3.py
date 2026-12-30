#!/usr/bin/env python3
"""DATN Privacy Attachment Sender V2."""

import hashlib
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import PurePosixPath

MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
HASH_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
PART_RE = re.compile(r"[A-Za-z0-9_.-]{1,180}", re.ASCII)


def build_message(
    config,
    alert_id,
    rule_id,
    old_hash,
    data,
    source_relative_path="KhachHang.txt",
):
    if not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_ALERT_ID")

    if rule_id not in ("100420", "100421"):
        raise ValueError("INVALID_RULE_ID")

    if not HASH_RE.fullmatch(old_hash):
        raise ValueError("INVALID_SHA256")

    if not isinstance(data, bytes):
        raise ValueError("INVALID_ATTACHMENT_DATA")

    if len(data) > MAX_ATTACHMENT_SIZE:
        raise ValueError("ATTACHMENT_TOO_LARGE")

    if hashlib.sha256(data).hexdigest() != old_hash:
        raise ValueError("ATTACHMENT_HASH_MISMATCH")

    if not isinstance(source_relative_path, str):
        raise ValueError("INVALID_SOURCE_PATH")

    if "\\" in source_relative_path:
        raise ValueError("INVALID_SOURCE_PATH")

    relative = PurePosixPath(source_relative_path)

    if (
        relative.is_absolute()
        or not relative.parts
        or any(
            part in ("", ".", "..")
            or not PART_RE.fullmatch(part)
            for part in relative.parts
        )
    ):
        raise ValueError("UNSAFE_SOURCE_PATH")

    sender = config["SMTP_USER"]
    recipient = config["SMTP_TO"]

    if not sender or not recipient:
        raise ValueError("INVALID_EMAIL_CONFIGURATION")

    action = "MODIFIED" if rule_id == "100420" else "DELETED"

    windows_path = (
        "C:\\FIM-Lab\\Privacy\\"
        + "\\".join(relative.parts)
    )

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = (
        f"[DATN PRIVACY] VERIFIED BACKUP - {action} - {alert_id}"
    )

    msg.set_content(
        "DATN Privacy Evidence Notification\n\n"
        f"Alert ID: {alert_id}\n"
        f"Rule ID: {rule_id}\n"
        f"Event: {action}\n"
        f"Original file: {windows_path}\n"
        f"Old SHA256: {old_hash}\n"
        f"Verified previous version size: {len(data)} bytes\n"
        "SHA256 verification: PASS\n\n"
        "The verified previous version is retained "
        "in the Wazuh Server backup repository.\n"
        "No file is attached to this email.\n"
        "Contact the authorized administrator "
        "for evidence retrieval.\n"
    )

    if msg.is_multipart() or list(msg.iter_attachments()):
        raise ValueError("UNEXPECTED_EMAIL_ATTACHMENT")

    return msg


def send_message(config, msg):
    host = config["SMTP_HOST"]
    port = int(config["SMTP_PORT"])

    if port == 465:
        with smtplib.SMTP_SSL(
            host,
            port,
            timeout=20,
            context=ssl.create_default_context(),
        ) as smtp:
            smtp.login(
                config["SMTP_USER"],
                config["SMTP_APP_PASSWORD"],
            )
            refused = smtp.send_message(msg)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)

    elif port == 587:
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(
                config["SMTP_USER"],
                config["SMTP_APP_PASSWORD"],
            )
            refused = smtp.send_message(msg)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)

    else:
        raise ValueError("UNSUPPORTED_SMTP_PORT")


if __name__ == "__main__":
    print("PRIVACY_ATTACHMENT_SENDER_V2_READY=YES")
    print("SMTP_CONNECTION_OPENED=NO")
    print("EMAIL_SENT=NO")
