#!/usr/bin/env python3

import argparse
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

BASE = Path("/var/lib/datn-backup")
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
SIGNATURES = BASE / "signatures"
PUBLIC = Path("/etc/datn-backup/keys/public.pem")

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,180}\.txt$")


def secure_read(path, expected_mode):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        info = os.fstat(fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_gid != 0
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != expected_mode
        ):
            raise RuntimeError("UNTRUSTED_FILE: " + str(path))

        with os.fdopen(os.dup(fd), "rb") as f:
            return f.read()
    finally:
        os.close(fd)


def verify(name, archive, manifest, signature):
    if not NAME_RE.fullmatch(name):
        raise RuntimeError("INVALID_ARCHIVE_NAME")

    archive_data = secure_read(archive, 0o400)
    manifest_data = secure_read(manifest, 0o400)
    signature_data = secure_read(signature, 0o400)

    if len(signature_data) != 64:
        raise RuntimeError("INVALID_SIGNATURE_SIZE")

    if len(archive_data) > 10 * 1024 * 1024:
        raise RuntimeError("ARCHIVE_TOO_LARGE")

    if not re.fullmatch(
        rb"[a-f0-9]{64}  " + re.escape(name.encode()) + rb"\n",
        manifest_data
    ):
        raise RuntimeError("INVALID_MANIFEST_FORMAT")

    temp_base = Path("/var/lib/datn-privacy-attachment/tmp")
    temp_info = temp_base.lstat()

    if (
        not stat.S_ISDIR(temp_info.st_mode)
        or temp_info.st_uid != 0
        or temp_info.st_gid != 0
        or stat.S_IMODE(temp_info.st_mode) != 0o700
    ):
        raise RuntimeError("UNTRUSTED_VERIFIER_TEMP_DIRECTORY")

    with tempfile.TemporaryDirectory(
        prefix=".verifier-",
        dir=str(temp_base)
    ) as tmp:
        tmp = Path(tmp)

        manifest_file = tmp / "manifest"
        signature_file = tmp / "signature"

        manifest_file.write_bytes(manifest_data)
        signature_file.write_bytes(signature_data)

        result = subprocess.run(
            [
                "openssl", "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey", str(PUBLIC),
                "-sigfile", str(signature_file),
                "-rawin",
                "-in", str(manifest_file),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        if result.returncode != 0:
            raise RuntimeError("ED25519_SIGNATURE_INVALID")

    expected_hash = manifest_data.split()[0].decode()
    actual_hash = hashlib.sha256(archive_data).hexdigest()

    if actual_hash != expected_hash:
        raise RuntimeError("ARCHIVE_SHA256_MISMATCH")

    print("SIGNATURE_VERIFICATION=PASS")
    print("ARCHIVE_SHA256_VERIFICATION=PASS")
    print("ARCHIVE_SHA256=" + actual_hash)
    print("EVIDENCE_INTEGRITY=PASS")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("name")
    parser.add_argument("--archive")
    parser.add_argument("--manifest")
    parser.add_argument("--signature")

    args = parser.parse_args()

    archive = Path(args.archive) if args.archive else VERSIONS / args.name
    manifest = Path(args.manifest) if args.manifest else MANIFESTS / (args.name + ".sha256")
    signature = Path(args.signature) if args.signature else SIGNATURES / (args.name + ".sha256.sig")

    verify(args.name, archive, manifest, signature)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("VERIFICATION=FAIL")
        print("REASON=" + str(exc))
        raise SystemExit(1)
