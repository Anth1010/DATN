
#!/usr/bin/env python3
import hashlib
import json
import os
import re
import stat
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("/var/lib/datn-backup")
INCOMING = BASE / "incoming"
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
LOGS = BASE / "logs"

SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,100}\.ready$")
MAX_SIZE = 10 * 1024 * 1024
STABLE_SECONDS = 5


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def audit(status, **fields):
    record = {
        "timestamp_utc": utc_now(),
        "status": status,
        **fields,
    }

    path = LOGS / "backup_audit.jsonl"

    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def process_file(source):
    name = source.name

    if not SAFE_NAME.fullmatch(name):
        return

    before = source.lstat()

    if not stat.S_ISREG(before.st_mode):
        audit("REJECTED", source=name, reason="not_regular_file")
        return

    if before.st_size > MAX_SIZE:
        audit("REJECTED", source=name, reason="too_large")
        return

    if time.time() - before.st_mtime < STABLE_SECONDS:
        return

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(source, flags)

    try:
        opened = os.fstat(fd)

        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("not_regular_file")

        if opened.st_size > MAX_SIZE:
            raise ValueError("too_large")

        if (opened.st_dev, opened.st_ino) != (
            before.st_dev, before.st_ino
        ):
            raise ValueError("source_replaced")

        version_id = (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            + "_"
            + uuid.uuid4().hex
        )

        version_name = name[:-6] + "_" + version_id + ".txt"
        final_path = VERSIONS / version_name
        manifest_path = MANIFESTS / (version_name + ".sha256")

        temp_path = VERSIONS / (".tmp_" + uuid.uuid4().hex)
        temp_manifest = MANIFESTS / (".tmp_" + uuid.uuid4().hex)

        published = False
        manifest_published = False

        try:
            digest = hashlib.sha256()
            total = 0

            out_fd = os.open(
                temp_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o400,
            )

            with os.fdopen(out_fd, "wb") as out:
                with os.fdopen(os.dup(fd), "rb") as inp:
                    while True:
                        block = inp.read(1024 * 1024)

                        if not block:
                            break

                        total += len(block)

                        if total > MAX_SIZE:
                            raise ValueError("too_large_during_copy")

                        out.write(block)
                        digest.update(block)

                out.flush()
                os.fsync(out.fileno())

            after_fd = os.fstat(fd)
            after_path = source.lstat()

            # Detect changes to size, inode, and modification metadata.
            signature_before = (
                opened.st_dev,
                opened.st_ino,
                opened.st_size,
                opened.st_mtime_ns,
                opened.st_ctime_ns,
            )

            signature_after = (
                after_fd.st_dev,
                after_fd.st_ino,
                after_fd.st_size,
                after_fd.st_mtime_ns,
                after_fd.st_ctime_ns,
            )

            if signature_before != signature_after:
                raise ValueError("source_changed_during_copy")

            if (
                after_path.st_dev != opened.st_dev
                or after_path.st_ino != opened.st_ino
            ):
                raise ValueError("source_replaced_during_copy")

            checksum = digest.hexdigest()

            if sha256_file(temp_path) != checksum:
                raise ValueError("temporary_checksum_mismatch")

            with open(temp_manifest, "x", encoding="utf-8") as f:
                f.write(f"{checksum}  {version_name}\n")
                f.flush()
                os.fsync(f.fileno())

            os.chmod(temp_path, 0o400)
            os.chmod(temp_manifest, 0o400)

            # Hard links provide no-overwrite publication.
            os.link(temp_path, final_path, follow_symlinks=False)
            published = True
            sync_directory(VERSIONS)

            os.link(
                temp_manifest,
                manifest_path,
                follow_symlinks=False,
            )
            manifest_published = True
            sync_directory(MANIFESTS)

            if sha256_file(final_path) != checksum:
                raise ValueError("published_checksum_mismatch")

            # DATN_HARDLINK_RELEASE_BEFORE_SIGNING_V1
            # Release temporary hard-link names before secure_read().
            temp_path.unlink()
            temp_manifest.unlink()

            sync_directory(VERSIONS)
            sync_directory(MANIFESTS)

            # DATN_ED25519_AUTO_SIGN_V1
            signer_result = subprocess.run(
                [
                    "/usr/bin/python3",
                    "/opt/datn/backup/datn_evidence_signer.py",
                    version_name,
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

            if signer_result.returncode != 0:
                raise RuntimeError(
                    "ED25519_SIGNING_FAILED: "
                    + signer_result.stderr[-1500:]
                )

            signature_path = (
                BASE / "signatures"
                / (version_name + ".sha256.sig")
            )

            if (
                not signature_path.is_file()
                or signature_path.is_symlink()
                or signature_path.stat().st_size != 64
            ):
                raise RuntimeError("SIGNATURE_OUTPUT_INVALID")

            # Verify the published evidence before deleting incoming.
            verifier_result = subprocess.run(
                [
                    "/usr/bin/python3",
                    "/opt/datn/backup/datn_evidence_verifier.py",
                    version_name,
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

            if verifier_result.returncode != 0:
                raise RuntimeError(
                    "EVIDENCE_VERIFICATION_FAILED: "
                    + verifier_result.stderr[-1500:]
                )

            audit(
                "SUCCESS",
                source=name,
                version=version_name,
                size=total,
                sha256=checksum,
                signature=str(signature_path),
                signature_status="VERIFIED",
            )

            print("ED25519_SIGNING=PASS")
            print("EVIDENCE_VERIFICATION=PASS")

            # Delete incoming only if its identity and metadata
            # still match the verified source.
            latest = source.lstat()
            current = os.fstat(fd)

            if (
                latest.st_dev == opened.st_dev
                and latest.st_ino == opened.st_ino
                and latest.st_size == opened.st_size
                and latest.st_mtime_ns == opened.st_mtime_ns
                and latest.st_ctime_ns == opened.st_ctime_ns
                and current.st_size == opened.st_size
                and current.st_mtime_ns == opened.st_mtime_ns
                and current.st_ctime_ns == opened.st_ctime_ns
            ):
                source.unlink()
                sync_directory(INCOMING)

            print(f"BACKUP_OK: {version_name} SHA256={checksum}")

        except Exception:
            # Preserve published files for forensic inspection.
            # Never overwrite or remove an existing archived version.
            if published or manifest_published:
                audit(
                    "INCOMPLETE",
                    source=name,
                    version=version_name,
                    version_published=published,
                    manifest_published=manifest_published,
                )
            raise

        finally:
            temp_path.unlink(missing_ok=True)
            temp_manifest.unlink(missing_ok=True)

    finally:
        os.close(fd)


def main():
    failures = 0

    for source in sorted(INCOMING.iterdir()):
        try:
            process_file(source)
        except Exception as exc:
            failures += 1
            audit(
                "ERROR",
                source=source.name,
                reason=str(exc),
            )
            print(f"BACKUP_ERROR: {source.name}: {exc}")

    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
