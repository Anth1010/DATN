#!/usr/bin/env python3
"""DATN Privacy Attachment Sender."""

import hashlib
import re
import smtplib
import ssl
from email.message import EmailMessage

MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024

ID_RE = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)
HASH_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


def build_message(config, alert_id, rule_id, old_hash, data):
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

    sender = config["SMTP_USER"]
    recipient = config["SMTP_TO"]

    if not sender or not recipient:
        raise ValueError("INVALID_EMAIL_CONFIGURATION")

    action = "MODIFIED" if rule_id == "100420" else "DELETED"

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = (
        f"[DATN PRIVACY] OLD FILE - {action} - {alert_id}"
    )

    msg.set_content(
        "DATN Privacy Attachment Recovery\n\n"
        f"Alert ID: {alert_id}\n"
        f"Rule ID: {rule_id}\n"
        f"Event: {action}\n"
        "File: C:\\FIM-Lab\\Privacy\\KhachHang.txt\n"
        f"Old SHA256: {old_hash}\n"
        f"Attachment size: {len(data)} bytes\n\n"
        "The attached file is the verified previous version.\n"
        "Handle this file as confidential evidence.\n"
    )

    msg.add_attachment(
        data,
        maintype="application",
        subtype="octet-stream",
        filename=f"KhachHang_before_{action.lower()}.txt",
    )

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
            smtp.send_message(msg)

    elif port == 587:
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(
                config["SMTP_USER"],
                config["SMTP_APP_PASSWORD"],
            )
            smtp.send_message(msg)

    else:
        raise ValueError("UNSUPPORTED_SMTP_PORT")


if __name__ == "__main__":
    print("PRIVACY_ATTACHMENT_SENDER_READY=YES")
    print("SMTP_CONNECTION_OPENED=NO")
    print("EMAIL_SENT=NO")
