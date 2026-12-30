#!/usr/bin/env python3
"""DATN Privacy V4 signed ZIP lookup."""

import json
import re
import subprocess
import stat
import zipfile
import hashlib
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone

BASE = Path("/var/lib/datn-backup")
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
SIGNATURES = BASE / "signatures"
VERIFIER = Path("/opt/datn/backup/datn_evidence_verifier_candidate2.py")

ALERTS = Path("/var/ossec/logs/alerts/alerts.json")
MAX_SIZE = 10 * 1024 * 1024

ID_RE = re.compile(r"[0-9]+\.[0-9]+")
HASH_RE = re.compile(r"[a-f0-9]{64}")
ARCHIVE_RE = re.compile(
    r"(Privacy_[A-Za-z0-9_-]+)_(20[0-9]{6}T[0-9]{6}Z)_"
    r"[A-Za-z0-9_-]+\.txt"
)

class BackupReference:
    def __init__(self, archive, member):
        self.name = "PV4::" + archive + "::" + member


def valid_member(name):
    if not isinstance(name, str) or not name:
        return False

    if (
        name.startswith("/")
        or name.endswith("/")
        or "\\" in name
        or "\x00" in name
    ):
        return False

    # Inspect raw components before path normalization.
    parts = name.split("/")

    if not parts:
        return False

    invalid_chars = '<>:"|?*'

    reserved = {"CON", "PRN", "AUX", "NUL"}

    for part in parts:
        if part in ("", ".", ".."):
            return False

        if len(part) > 255:
            return False

        if any(
            ord(ch) < 32
            or ord(ch) == 127
            or ch in invalid_chars
            for ch in part
        ):
            return False

        # Windows removes trailing dots and spaces.
        if part != part.rstrip(" ."):
            return False

        # Reject reserved Windows device names.
        stem = part.split(".", 1)[0].upper()

        if stem in reserved:
            return False

        if re.fullmatch(r"(?:COM|LPT)[1-9]", stem):
            return False

    return True


def find_alert(alert_id):
    if not ID_RE.fullmatch(alert_id):
        raise ValueError("INVALID_ALERT_ID")

    matches = []

    with ALERTS.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                item = json.loads(line)
            except Exception:
                continue

            if str(item.get("id")) == alert_id:
                matches.append(item)

    if len(matches) != 1:
        raise ValueError("ALERT_NOT_UNIQUE_OR_MISSING")

    alert = matches[0]
    rule = str(alert.get("rule", {}).get("id", ""))
    agent = str(alert.get("agent", {}).get("id", ""))
    fim = alert.get("syscheck", {})

    if agent != "001" or rule not in ("100420", "100421"):
        raise ValueError("INVALID_AGENT_OR_RULE")

    path = str(fim.get("path", "")).replace("/", "\\").lower()
    prefix = "c:\\fim-lab\\privacy\\"

    if not path.startswith(prefix):
        raise ValueError("PRIVACY_PATH_REQUIRED")

    relative = path[len(prefix):].replace("\\", "/")

    if not valid_member(relative):
        raise ValueError("INVALID_PRIVACY_RELATIVE_PATH")

    event = "modified" if rule == "100420" else "deleted"

    if fim.get("event") != event:
        raise ValueError("INVALID_FIM_EVENT")

    keys = (
        ("sha256_before",)
        if rule == "100420"
        else ("sha256_before", "sha256", "sha256_after")
    )

    old_hash = next(
        (
            str(fim.get(k, "")).lower()
            for k in keys
            if HASH_RE.fullmatch(str(fim.get(k, "")).lower())
        ),
        None
    )

    if not old_hash:
        raise ValueError("OLD_SHA256_UNAVAILABLE")

    timestamp = datetime.fromisoformat(
        alert["timestamp"].replace("Z", "+00:00")
    ).astimezone(timezone.utc)

    return rule, old_hash, timestamp


def verify_archive(name):
    result = subprocess.run(
        ["/usr/bin/python3", str(VERIFIER), name],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        raise ValueError("ARCHIVE_SIGNATURE_VERIFICATION_FAILED")

    if "EVIDENCE_INTEGRITY=PASS" not in result.stdout:
        raise ValueError("ARCHIVE_INTEGRITY_NOT_CONFIRMED")


def inspect_archive(name, relative, expected_hash):
    archive = VERSIONS / name

    verify_archive(name)

    with zipfile.ZipFile(archive, "r") as z:
        names = z.namelist()

        if len(names) != len(set(names)):
            raise ValueError("DUPLICATE_ZIP_ENTRIES")

        # Reject unsafe paths and non-regular Unix ZIP members.
        for member_info in z.infolist():
            member_name = member_info.filename
            is_directory = member_info.is_dir()

            checked_name = (
                member_name[:-1] if is_directory else member_name
            )

            if not valid_member(checked_name):
                raise ValueError("UNSAFE_ZIP_MEMBER_PATH")

            if member_info.flag_bits & 0x1:
                raise ValueError("ENCRYPTED_ZIP_MEMBER")

            if member_info.create_system == 3:
                unix_mode = (
                    member_info.external_attr >> 16
                ) & 0xFFFF

                file_type = stat.S_IFMT(unix_mode)

                if file_type not in (
                    0, stat.S_IFREG, stat.S_IFDIR
                ):
                    raise ValueError("UNSAFE_ZIP_MEMBER_TYPE")

                if is_directory:
                    if file_type not in (0, stat.S_IFDIR):
                        raise ValueError("ZIP_DIRECTORY_TYPE_MISMATCH")

                    if member_info.file_size != 0:
                        raise ValueError("ZIP_DIRECTORY_HAS_CONTENT")

                elif file_type == stat.S_IFDIR:
                    raise ValueError("ZIP_FILE_TYPE_MISMATCH")

        if "DATN-MANIFEST.json" not in names:
            raise ValueError("ZIP_MANIFEST_MISSING")

        manifest = json.loads(z.read("DATN-MANIFEST.json"))

        if not isinstance(manifest, list):
            raise ValueError("INVALID_ZIP_MANIFEST")

        records = [
            r for r in manifest
            if isinstance(r, dict) and r.get("path") == relative
        ]

        if len(records) != 1:
            raise ValueError("PRIVACY_FILE_NOT_UNIQUE")

        record = records[0]

        if (
            record.get("sha256") != expected_hash
            or not isinstance(record.get("size"), int)
            or record["size"] < 0
            or record["size"] > MAX_SIZE
            or relative not in names
        ):
            raise ValueError("PRIVACY_MANIFEST_MISMATCH")

        info = z.getinfo(relative)

        if info.file_size != record["size"]:
            raise ValueError("ZIP_MEMBER_SIZE_MISMATCH")

        if info.file_size > MAX_SIZE:
            raise ValueError("ZIP_MEMBER_TOO_LARGE")

        if info.is_dir():
            raise ValueError("ZIP_MEMBER_IS_DIRECTORY")

        data = z.read(relative)

        if (
            len(data) != record["size"]
            or hashlib.sha256(data).hexdigest() != expected_hash
        ):
            raise ValueError("ZIP_MEMBER_HASH_MISMATCH")

        return len(data)


def find_version(old_hash, alert_time):
    matches = []

    for path in VERSIONS.glob("Privacy_*.txt"):
        m = ARCHIVE_RE.fullmatch(path.name)

        if not m:
            continue

        created = datetime.strptime(
            m.group(2), "%Y%m%dT%H%M%SZ"
        ).replace(tzinfo=timezone.utc)

        if created > alert_time:
            continue

        try:
            with zipfile.ZipFile(path, "r") as z:
                manifest = json.loads(
                    z.read("DATN-MANIFEST.json")
                )

            for record in manifest:
                if not isinstance(record, dict):
                    continue

                relative = record.get("path")

                if not isinstance(relative, str) or not valid_member(relative):
                    continue

                if record.get("sha256") != old_hash:
                    continue

                size = inspect_archive(
                    path.name, relative, old_hash
                )

                matches.append((
                    created,
                    BackupReference(path.name, relative),
                    size
                ))

        except Exception:
            continue

    if not matches:
        raise ValueError("SIGNED_PRIVACY_OLD_VERSION_NOT_FOUND")

    matches.sort(key=lambda x: x[0])

    return matches[-1]


if __name__ == "__main__":
    print("PRIVACY_LOOKUP_V3_READY=YES")
    print("EMAIL_SENT=NO")
