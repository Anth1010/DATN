#!/usr/bin/env python3

import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path("/var/lib/datn-backup")
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
SIGNATURES = BASE / "signatures"

PRIVATE = Path("/etc/datn-backup/keys/private.pem")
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


def main():
    if len(sys.argv) != 2:
        raise RuntimeError("USAGE: signer.py ARCHIVE_NAME")

    name = sys.argv[1]

    if not NAME_RE.fullmatch(name):
        raise RuntimeError("INVALID_ARCHIVE_NAME")

    for directory in (VERSIONS, MANIFESTS):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("UNTRUSTED_DIRECTORY")

    if PRIVATE.is_symlink() or PUBLIC.is_symlink():
        raise RuntimeError("KEY_SYMLINK_REJECTED")

    archive = VERSIONS / name
    manifest = MANIFESTS / (name + ".sha256")

    archive_data = secure_read(archive, 0o400)
    manifest_data = secure_read(manifest, 0o400)

    digest = hashlib.sha256(archive_data).hexdigest()

    expected = (
        digest + "  " + name + "\n"
    ).encode("ascii")

    if manifest_data != expected:
        raise RuntimeError("ARCHIVE_MANIFEST_MISMATCH")

    SIGNATURES.mkdir(mode=0o700, exist_ok=True)

    directory_info = SIGNATURES.lstat()

    if (
        not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != 0
        or stat.S_IMODE(directory_info.st_mode) != 0o700
    ):
        raise RuntimeError("UNTRUSTED_SIGNATURE_DIRECTORY")

    signature = SIGNATURES / (name + ".sha256.sig")

    if signature.exists() or signature.is_symlink():
        raise RuntimeError("SIGNATURE_ALREADY_EXISTS")

    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        tmp = Path(tmp)
        source = tmp / "manifest"
        output = tmp / "signature"

        source.write_bytes(manifest_data)

        subprocess.run(
            [
                "openssl", "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey", str(PRIVATE),
                "-in", str(source),
                "-out", str(output),
            ],
            check=True,
        )

        signed_data = output.read_bytes()

        if len(signed_data) != 64:
            raise RuntimeError("INVALID_ED25519_SIGNATURE_SIZE")

        subprocess.run(
            [
                "openssl", "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey", str(PUBLIC),
                "-sigfile", str(output),
                "-rawin",
                "-in", str(source),
            ],
            check=True,
        )

        temporary = SIGNATURES / (".tmp_" + os.urandom(16).hex())

        fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o400,
        )

        try:
            with os.fdopen(fd, "wb") as f:
                f.write(signed_data)
                f.flush()
                os.fsync(f.fileno())

            os.link(temporary, signature, follow_symlinks=False)

        finally:
            temporary.unlink(missing_ok=True)

    print("SIGNATURE_CREATED=PASS")
    print("ARCHIVE=", name)
    print("ARCHIVE_SHA256=", digest)
    print("SIGNATURE_SIZE=", signature.stat().st_size)
    print("SIGNATURE_VERIFICATION=PASS")
    print("SIGNATURE_PATH=", signature)


if __name__ == "__main__":
    main()
