#!/usr/bin/env python3
"""DATN V4 authenticated backup processor - integration staging only."""

import importlib.util
from pathlib import Path

BASE = Path("/var/lib/datn-backup")
INCOMING = BASE / "incoming-v4"
VERSIONS = BASE / "versions"
MANIFESTS = BASE / "manifests"
LOGS = BASE / "logs"

PAIR_VERIFIER_PATH = Path(
    "/opt/datn/backup/backup_pair_verifier_v4_bytes.py"
)

SAFE_WRITER_PATH = Path(
    "/opt/datn/backup/backup_verified_writer_v4_safe.py"
)

def load_module(name, path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("INVALID_MODULE_PATH")

    spec = importlib.util.spec_from_file_location(name, path)

    if spec is None or spec.loader is None:
        raise RuntimeError("MODULE_LOAD_FAILED")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def verify_snapshot_pair(snapshot_path, metadata_path):
    verifier = load_module(
        "datn_v4_pair_verifier",
        PAIR_VERIFIER_PATH
    )

    return verifier.verify_backup_pair(
        snapshot_path,
        metadata_path
    )

def write_authenticated_temp(verified, temp_path):
    writer = load_module(
        "datn_v4_safe_writer",
        SAFE_WRITER_PATH
    )

    return writer.write_verified_temp(
        verified,
        temp_path
    )

def process_file(source):
    raise RuntimeError("V4_PROCESSING_NOT_IMPLEMENTED")

def main():
    raise SystemExit("V4_INTEGRATION_STAGING_DISABLED")

if __name__ == "__main__":
    main()
