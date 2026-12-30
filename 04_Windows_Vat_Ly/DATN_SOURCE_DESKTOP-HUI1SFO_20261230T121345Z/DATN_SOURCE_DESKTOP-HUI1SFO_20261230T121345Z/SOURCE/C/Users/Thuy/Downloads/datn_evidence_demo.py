import os
import re
import json
import time
import signal
import shutil
import hashlib
import tempfile
import runpy
from pathlib import Path
 
os.umask(0o077)
 
GREEN = "\033[92m"
RED = "\033[91m"
BLUE = "\033[96m"
END = "\033[0m"
 
def title(s):
    print("\n" + BLUE + "=" * 75)
    print(s)
    print("=" * 75 + END)
 
def ask(prompt):
    print(prompt, end="", flush=True)
    with open("/dev/tty") as f:
        return f.readline().strip()
 
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
 
def inventory(path):
    return {
        p.name: sha(p.read_bytes())
        for p in path.iterdir()
        if p.is_file()
    }
 
def interrupt(*args):
    raise KeyboardInterrupt
 
signal.signal(signal.SIGTERM, interrupt)
signal.signal(signal.SIGHUP, interrupt)
 
title("MINI-SOC - EVIDENCE INTEGRITY DEMONSTRATION")
 
CASE = ask("Nhap Case ID: ")
 
assert re.fullmatch(
    r"KB13_[A-Za-z0-9_]{1,160}", CASE
)
 
ROOT = Path("/var/ossec/datn-evidence") / CASE
 
HISTORY = Path(
    "/var/log/datn-evidence/verification-history.jsonl"
)
 
ALERTS = Path(
    "/var/ossec/logs/alerts/alerts.json"
)
 
STATE = Path(
    "/var/ossec/var/datn-gmail/evidence-alert-state.json"
)
 
FILES = [
    "alert.json",
    "manifest.json",
    "manifest.hmac.json"
]
 
assert ROOT.is_dir()
assert not ROOT.is_symlink()
 
for p in ROOT.iterdir():
    assert p.is_file()
    assert not p.is_symlink()
    assert p.stat().st_nlink == 1
 
for name in FILES:
    assert (ROOT / name).is_file()
 
def latest_verification():
    latest = None
 
    with HISTORY.open() as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
 
            if r.get("case_id") == CASE:
                latest = r
 
    return latest
 
def show_result(r):
 
    print("CASE ID:", CASE)
    print("RESULT:", r.get("result"))
    print("REASON:", r.get("reason"))
 
    expected = r.get("expected_sha256")
    actual = r.get("actual_sha256")
 
    print("\n===== EVIDENCE SHA-256 =====")
    print("Expected:", expected)
    print("Actual  :", actual)
 
    if expected and actual:
        print(
            "SHA-256:",
            "MATCH" if expected == actual else "MISMATCH"
        )
    else:
        print("SHA-256: NOT_VERIFIED")
 
    print("Expected Size:", r.get("expected_size"))
    print("Actual Size  :", r.get("actual_size"))
 
    print("\n===== HMAC VERIFICATION =====")
    print("Manifest HMAC:", r.get("hmac_status"))
    print("HMAC Result:", r.get("hmac_result"))
    print("Reason Code:", r.get("hmac_reason_code"))
 
    print("\n===== SIGNED TRUSTED REFERENCE =====")
    print("Current Manifest:", r.get("manifest_sha256"))
    print("Trusted Manifest:", r.get("anchor_manifest_sha256"))
    print("Anchor Status:", r.get("anchor_status"))
 
    color = GREEN if r["result"] == "PASS" else RED
 
    print(
        color +
        "\nFINAL VERIFICATION: " + r["result"] +
        END
    )
 
# =====================================================
# 1. BASELINE
# =====================================================
 
title("KIEM TRA HO SO BAN DAU")
 
initial = latest_verification()
 
assert initial is not None
assert initial["result"] == "PASS"
assert initial["hmac_status"] == "MATCH"
assert initial["anchor_status"] == "MATCH"
assert initial["reference_policy"] == "SIGNED_FORWARD"
 
assert sha(
    (ROOT / "alert.json").read_bytes()
) == initial["actual_sha256"]
 
assert sha(
    (ROOT / "manifest.json").read_bytes()
) == initial["anchor_manifest_sha256"]
 
assert str(json.loads(
    (ROOT / "manifest.json").read_bytes()
)["rule_id"]) == "100201"
 
show_result(initial)
 
assert ask(
    "\nNhap DEMO de xac nhan ho so thu nghiem: "
) == "DEMO"
 
# =====================================================
# 2. BACKUP
# =====================================================
 
title("SAO LUU HO SO GOC")
 
BACKUP = Path(tempfile.mkdtemp(
    prefix="DATN-DEMO-BACKUP-",
    dir="/root"
)) / CASE
 
shutil.copytree(ROOT, BACKUP)
 
baseline = inventory(ROOT)
 
assert baseline == inventory(BACKUP)
 
original = {
    name: (ROOT / name).read_bytes()
    for name in FILES
}
 
print("BACKUP:", BACKUP)
print("BACKUP INTEGRITY: PASS")
 
# =====================================================
# 3. HELPER FUNCTIONS
# =====================================================
 
V = runpy.run_path(
    "/opt/datn/datn-evidence-verifier.py"
)
 
hm = V["load_hmac_module"]()
 
assert hm.verify_case(
    ROOT, CASE, V["HMAC_KEY_PATH"]
)["result"] == "PASS"
 
def overwrite(name, data):
 
    p = ROOT / name
 
    assert not p.is_symlink()
    assert p.stat().st_nlink == 1
 
    with p.open("r+b") as f:
        f.seek(0)
        f.write(data)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
 
def position(path):
    s = path.stat()
    return s.st_ino, s.st_size
 
def rows(path, pos):
 
    inode, offset = pos
 
    with path.open("rb") as f:
 
        s = os.fstat(f.fileno())
 
        if s.st_ino == inode and s.st_size >= offset:
            f.seek(offset)
 
        for line in f:
            try:
                yield json.loads(line)
            except ValueError:
                pass
 
def wait_for(fn, timeout=120):
 
    deadline = time.monotonic() + timeout
 
    while time.monotonic() < deadline:
 
        result = fn()
 
        if result:
            print()
            return result
 
        print(".", end="", flush=True)
        time.sleep(3)
 
    print()
    return None
 
def mail_state():
    return json.loads(
        STATE.read_text()
    ).get(CASE)
 
# =====================================================
# 4. PREPARE TEST CASES
# =====================================================
 
old_alert = original["alert.json"]
 
assert b"192.168.56.10" in old_alert
 
bad_alert = old_alert.replace(
    b"192.168.56.10",
    b"192.168.56.11", 1
)
 
assert bad_alert != old_alert
assert len(bad_alert) == len(old_alert)
json.loads(bad_alert)
 
old_manifest = original["manifest.json"]
 
old_hash = json.loads(
    old_manifest
)["evidence"]["sha256"]
 
assert old_hash == sha(old_alert)
 
new_manifest = old_manifest.replace(
    old_hash.encode(),
    sha(bad_alert).encode(), 1
)
 
assert json.loads(
    new_manifest
)["evidence"]["sha256"] == sha(bad_alert)
 
# Prepare a valid HMAC on an isolated test copy.
# Never print or export the secret key.
 
with tempfile.TemporaryDirectory(
    prefix="DATN-DEMO-STAGING-"
) as tmp:
 
    copy = Path(tmp) / CASE
 
    shutil.copytree(BACKUP, copy)
 
    (copy / "alert.json").write_bytes(bad_alert)
 
    (copy / "manifest.json").write_bytes(
        new_manifest
    )
 
    (copy / "manifest.hmac.json").unlink()
 
    hm.seal_case(
        copy, CASE, V["HMAC_KEY_PATH"]
    )
 
    assert hm.verify_case(
        copy, CASE, V["HMAC_KEY_PATH"]
    )["result"] == "PASS"
 
    new_hmac = (
        copy / "manifest.hmac.json"
    ).read_bytes()
 
tests = [
    (
        "01 - SUA ALERT",
        {
            "alert.json": bad_alert
        },
        "HMAC verification failed: EVIDENCE_MISMATCH"
    ),
    (
        "02 - SUA ALERT VA MANIFEST",
        {
            "alert.json": bad_alert,
            "manifest.json": new_manifest
        },
        "HMAC verification failed: HMAC_MISMATCH"
    ),
    (
        "03 - SUA ALERT, MANIFEST VA HMAC HOP LE",
        {
            "alert.json": bad_alert,
            "manifest.json": new_manifest,
            "manifest.hmac.json": new_hmac
        },
        "Trusted manifest hash mismatch"
    )
]
 
# =====================================================
# 5. EXECUTE TESTS
# =====================================================
 
summary = []
 
for name, changes, expected_reason in tests:
 
    title("KICH BAN " + name)
 
    print("FILES TO MODIFY:")
 
    for filename in changes:
        print(" -", filename)
 
    ask("\nNhan ENTER de bat dau... ")
 
    assert inventory(ROOT) == baseline
 
    current = latest_verification()
 
    assert current["result"] == "PASS"
    assert current["hmac_status"] == "MATCH"
    assert current["anchor_status"] == "MATCH"
 
    hp = position(HISTORY)
    ap = position(ALERTS)
 
    previous_mail = mail_state()
 
    failure = None
    alarm = None
    accepted = False
 
    try:
 
        title("BUOC 1 - SUA DOI")
 
        print("Original IP: 192.168.56.10")
        print("Modified IP: 192.168.56.11")
 
        for filename, data in changes.items():
 
            print("\nFILE:", filename)
            print("Original SHA-256:", sha(original[filename]))
            print("Modified SHA-256:", sha(data))
 
            overwrite(filename, data)
 
        title("BUOC 2 - KIEM TRA SHA-256 NOI BO")
 
        expected = json.loads(
            (ROOT / "manifest.json").read_bytes()
        )["evidence"]["sha256"]
 
        actual = sha(
            (ROOT / "alert.json").read_bytes()
        )
 
        print("Expected (manifest):", expected)
        print("Actual (alert.json):", actual)
 
        print(
            "SHA-256:",
            "MATCH" if expected == actual else "MISMATCH"
        )
 
        title("BUOC 3 - KIEM TRA HMAC")
 
        h = hm.verify_case(
            ROOT, CASE, V["HMAC_KEY_PATH"]
        )
 
        print("Manifest HMAC:", h["hmac_status"])
        print("HMAC Result:", h["result"])
        print("Evidence Status:", h["evidence_status"])
        print("Reason:", h["reason_code"])
 
        title("BUOC 4 - VERIFIER TU DONG")
 
        failure = wait_for(lambda: next((
            r for r in rows(HISTORY, hp)
 
            if r.get("case_id") == CASE
            and r.get("result") == "FAIL"
            and r.get("reason") == expected_reason
 
        ), None))
 
        if failure:
            show_result(failure)
        else:
            print("EXPECTED RESULT NOT FOUND")
 
        title("BUOC 5 - CANH BAO WAZUH")
 
        alarm = wait_for(lambda: next((
            r for r in rows(ALERTS, ap)
 
            if str(r.get("rule", {}).get("id")) == "100412"
            and r.get("data", {}).get("case_id") == CASE
            and r.get("data", {}).get("reason") == expected_reason
 
        ), None), 45)
 
        if alarm:
 
            print("RULE ID: 100412")
            print("ALERT ID:", alarm.get("id"))
            print("TIMESTAMP:", alarm.get("timestamp"))
 
            title("BUOC 6 - CANH BAO GMAIL")
 
            def accepted_state():
 
                value = mail_state()
 
                if (
                    isinstance(value, str)
                    and value != previous_mail
                ):
                    return value
 
                return None
 
            accepted = bool(
                wait_for(accepted_state, 40)
            )
 
            print("SMTP STATE CHANGED:", accepted)
            print("CHECK GMAIL INBOX")
 
        else:
            print("RULE 100412 NOT FOUND")
 
    finally:
 
        title("BUOC 7 - KHOI PHUC HO SO GOC")
 
        recovery_pos = position(HISTORY)
 
        unexpected = []
 
        for filename in changes:
 
            raw = (ROOT / filename).read_bytes()
 
            if raw not in (
                original[filename],
                changes[filename]
            ):
                unexpected.append(filename)
                continue
 
            overwrite(
                filename,
                original[filename]
            )
 
            print("RESTORED:", filename)
 
        assert not unexpected, unexpected
 
        assert inventory(ROOT) == baseline
 
        print(GREEN + "ORIGINAL HASHES MATCH" + END)
 
    title("BUOC 8 - KIEM TRA SAU KHOI PHUC")
 
    recovery = wait_for(lambda: next((
        r for r in rows(HISTORY, recovery_pos)
 
        if r.get("case_id") == CASE
        and r.get("result") == "PASS"
        and r.get("hmac_status") == "MATCH"
        and r.get("anchor_status") == "MATCH"
 
    ), None))
 
    if recovery:
 
        show_result(recovery)
 
        print(
            GREEN +
            "\nRECOVERY: PASS" +
            END
        )
 
    summary.append({
        "test": name,
        "tampering_detected": bool(failure),
        "wazuh_alert": bool(alarm),
        "smtp_state_changed": accepted,
        "recovery": bool(recovery)
    })
 
    if not recovery:
        print("STOP: RECOVERY NOT CONFIRMED")
        break
 
# =====================================================
# 6. SUMMARY
# =====================================================
 
title("TONG KET THUC NGHIEM")
 
for r in summary:
    print(json.dumps(r))
 
print("CASE ID:", CASE)
print("BACKUP:", BACKUP)
 
print(
    "ALL ORIGINAL FILES UNCHANGED:",
    inventory(ROOT) == baseline
)
 
print("SIGNED REFERENCE CHANGED: NO")
print("KEY EXPORTED: NO")
print("CONFIGURATION CHANGED: NO")
print("GMAIL RECEIPT: CHECK INBOX")
