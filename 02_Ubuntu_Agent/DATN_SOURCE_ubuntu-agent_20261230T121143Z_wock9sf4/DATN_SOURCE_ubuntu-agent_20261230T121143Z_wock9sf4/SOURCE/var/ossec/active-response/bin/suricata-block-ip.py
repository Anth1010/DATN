#!/usr/bin/env python3
import sys
import json
import ipaddress
import subprocess
from datetime import datetime, timezone

LOG_FILE = "/var/ossec/logs/active-responses.log"
IPTABLES = "/usr/sbin/iptables"
LAB_NETWORK = ipaddress.ip_network("192.168.56.0/24")

PROTECTED_IPS = {
    ipaddress.ip_address("192.168.56.1"),
    ipaddress.ip_address("192.168.56.30"),
    ipaddress.ip_address("192.168.56.40"),
    ipaddress.ip_address("192.168.56.129"),
}

RULE_ID = "100201"
COMMENT = "DATN-SURICATA-AR"

def log(message):
    timestamp = datetime.now(timezone.utc).isoformat()
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"{timestamp} suricata-block-ip: {message}\n")


def iptables_rule(ip):
    return [
        "-s", ip, "-m", "comment",
        "--comment", COMMENT, "-j", "DROP"
    ]



def iptables_rule_exists(rule):
    check = subprocess.run(
        [IPTABLES, "-C", "INPUT"] + rule,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        env={
            "LC_ALL": "C",
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"
        }
    )

    if check.returncode == 0:
        return True

    if (
        check.returncode == 1
        and check.stderr.strip()
        == "iptables: Bad rule (does a matching rule exist in that chain?)."
    ):
        return False

    raise RuntimeError(
        "IPTABLES_CHECK_ERROR "
        + "returncode=" + str(check.returncode)
        + " stderr=" + check.stderr.strip()[:160]
    )


def main():
    line = sys.stdin.readline()
    if not line:
        return

    message = json.loads(line)
    command = message.get("command")
    parameters = message.get("parameters", {})
    alert = parameters.get("alert", {})
    data = alert.get("data", {})

    if str(alert.get("rule", {}).get("id")) != RULE_ID:
        log("Ignored: unexpected rule ID")
        return

    ip = data.get("src_ip")
    if not ip:
        log("Ignored: missing data.src_ip")
        return

    ip = str(ipaddress.ip_address(ip))

    source_ip = ipaddress.ip_address(ip)

    if source_ip not in LAB_NETWORK:
        log(f"Ignored: IP {ip} outside lab network")
        return

    if source_ip in PROTECTED_IPS:
        log(f"Ignored: protected IP {ip}")
        return
    rule = iptables_rule(ip)

    if command == "add":
        # Wazuh requires key negotiation for stateful AR.
        keys = {"keys": [ip]}
        print(json.dumps({
            "version": 1,
            "origin": {"name": "suricata-block-ip", "module": "active-response"},
            "command": "check_keys",
            "parameters": keys
        })	, flush=True)

        response_line = sys.stdin.readline()
        if not response_line:
            log("No response to check_keys")
            return

        response = json.loads(response_line)
        if response.get("command") != "continue":
            log(f"Key check rejected for {ip}")
            return

        exists = iptables_rule_exists(rule)

        if not exists:
            subprocess.run(
                [IPTABLES, "-I", "INPUT", "1"] + rule,
                check=True
            )
            log(f"ADD blocked {ip}")
        else:
            log(f"ADD already blocked {ip}")

    elif command == "delete":
        exists = iptables_rule_exists(rule)

        if exists:
            subprocess.run(
                [IPTABLES, "-D", "INPUT"] + rule,
                check=True
            )
            log(f"DELETE unblocked {ip}")
        else:
            log(f"DELETE no matching rule for {ip}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(f"ERROR {type(exc).__name__}: {exc}")
        sys.exit(1)
