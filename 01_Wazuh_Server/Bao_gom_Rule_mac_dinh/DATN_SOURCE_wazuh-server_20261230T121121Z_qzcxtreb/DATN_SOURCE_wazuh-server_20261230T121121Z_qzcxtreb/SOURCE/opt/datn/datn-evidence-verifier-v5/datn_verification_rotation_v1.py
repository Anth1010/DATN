
import os
import sys
import stat
import gzip
import shutil
import socket
import hashlib
import subprocess
from pathlib import Path

RUNTIME = Path(
    "/opt/datn/datn-evidence-verifier-v5/"
    "datn_verification_runtime_v1.py"
)

RUNTIME_HASH = '7833850a0b0ed330e902b7c7e854a81bc4b7d196aeb7512c051eed9e8fa4d06c'

CONFIG = Path(
    "/opt/datn/datn-evidence-verifier-v5/logrotate.conf"
)

CONFIG_HASH = "2f87334fa42f1b3928cc6b5685c279fede30326aa8e00dabb9ce80b87e425deb"

LOGROTATE = "/usr/sbin/logrotate"

def digest_file(path, compressed=False):
    digest = hashlib.sha256()

    opener = gzip.open if compressed else open

    with opener(path, "rb") as f:
        while True:
            data = f.read(1024 * 1024)

            if not data:
                break

            digest.update(data)

    return digest.hexdigest()

def rotate_locked(rt, config, status, archive, threshold):
    with rt.locked():
        if rt.read()["pending"] is not None:
            return "SKIPPED_PENDING_TRANSACTION"

        history = rt.paths["history"]
        s = history.lstat()

        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_uid != 0
            or s.st_nlink != 1
            or s.st_mode & 0o022
        ):
            raise ValueError("UNSAFE_HISTORY")

        if s.st_size < threshold:
            return "BELOW_THRESHOLD"

        directory = archive.lstat()

        if (
            not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != 0
            or directory.st_mode & 0o077
        ):
            raise ValueError("UNSAFE_ARCHIVE_DIRECTORY")

        free = shutil.disk_usage(history.parent).free

        if free < s.st_size + 512 * 1024 * 1024:
            raise RuntimeError("LOW_DISK_SPACE")

        old_hash = digest_file(history)

        before = set(archive.iterdir())

        subprocess.run([
            LOGROTATE,
            "-s", str(status),
            "-f", str(config)
        ], check=True, timeout=180)

        created = set(archive.iterdir()) - before

        files = [
            path for path in created
            if path.name.endswith(".gz")
        ]

        if len(files) != 1:
            raise RuntimeError("ARCHIVE_COUNT_MISMATCH")

        if digest_file(files[0], compressed=True) != old_hash:
            raise RuntimeError("ARCHIVE_INTEGRITY_MISMATCH")

        if (
            not history.is_file()
            or history.stat().st_size != 0
        ):
            raise RuntimeError("ACTIVE_HISTORY_INVALID")

        print("ARCHIVE_CREATED=" + files[0].name)
        print("ARCHIVE_INTEGRITY=PASS")
        print("ARCHIVE_SIZE_BYTES=" + str(files[0].stat().st_size))

        return "ROTATION_COMPLETE"

def main():
    if (
        os.geteuid() != 0
        or socket.gethostname().split(".")[0] != "wazuh-server"
    ):
        raise SystemExit("ABORT=WRONG_MACHINE_OR_USER")

    os.umask(0o077)

    import runpy

    if hashlib.sha256(RUNTIME.read_bytes()).hexdigest() != RUNTIME_HASH:
        raise ValueError("RUNTIME_INTEGRITY_MISMATCH")

    if hashlib.sha256(CONFIG.read_bytes()).hexdigest() != CONFIG_HASH:
        raise ValueError("CONFIG_INTEGRITY_MISMATCH")

    api = runpy.run_path(str(RUNTIME))

    rt = api["Runtime"](
        "/var/lib/datn-evidence-verifier/state.json",
        "/var/log/datn-evidence/verification-history.jsonl",
        "/var/log/datn-evidence/verification-events.jsonl",
        None
    )

    result = rotate_locked(
        rt,
        CONFIG,
        Path("/var/lib/datn-evidence-verifier/logrotate.status"),
        Path("/var/log/datn-evidence/archive"),
        128 * 1024 * 1024
    )

    print("DATN_ROTATION_RESULT=" + result)

if __name__ == "__main__":
    main()
