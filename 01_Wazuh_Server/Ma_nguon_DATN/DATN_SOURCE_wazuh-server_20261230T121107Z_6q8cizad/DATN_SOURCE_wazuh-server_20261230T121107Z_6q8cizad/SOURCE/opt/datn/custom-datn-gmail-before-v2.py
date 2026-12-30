#!/usr/bin/env python3

import json
import smtplib
import ssl
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

CONFIG_PATH = Path("/etc/datn/gmail.env")
ALLOWED_RULES = {"100103", "100410", "100411", "100412"}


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

    config = load_config()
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
