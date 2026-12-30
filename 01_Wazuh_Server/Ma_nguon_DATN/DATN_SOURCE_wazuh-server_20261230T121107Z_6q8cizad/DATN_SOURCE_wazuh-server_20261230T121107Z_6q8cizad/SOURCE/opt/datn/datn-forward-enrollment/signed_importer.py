
import os
import re
import json
import stat
import fcntl
import runpy
import shutil
import hashlib
import tempfile
from pathlib import Path
from collections import Counter

ROOT = Path("/var/ossec/datn-evidence")
INBOX = Path("/srv/datn-forward/inbox")

WORKDIR = Path(__file__).absolute().parent

RUNNER = Path(
    "/var/tmp/datn-fwd06c-mkrt5wvr/"
    "datn-evidence-verifier-r2.py"
)

RELEASE = RUNNER.parent / "datn-verifier-v3"

PENDING = Path(
    "/var/tmp/datn-fwd06d-r9kudtfd/"
    "pending-forward.json"
)

PRODUCTION = Path("/opt/datn/datn-verifier-v3")

PRODUCTION_RUNNER = Path(
    "/opt/datn/datn-evidence-verifier.py"
)

RUNNER_PIN = (
    "c233b7f423c3383bf74b93f89e1c9699"
    "cd1a24f6ba3e5f98a684b08e97a5a54e"
)

MAX_BUNDLE = 2 * 1024 * 1024

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def pins(root):
    return {
        str(p.relative_to(root)): sha(p.read_bytes())
        for p in root.rglob("*")
        if p.is_file() and not p.is_symlink()
    }

def normalize(rows):
    return {
        r["case_id"]: {
            k: v for k, v in r.items()
            if k != "verified_at_utc"
        }
        for r in rows
    }

def safe_read(path, limit, owner):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())

        need(
            stat.S_ISREG(s.st_mode)
            and s.st_uid == owner
            and s.st_nlink == 1
            and not s.st_mode & 0o022
            and 0 < s.st_size <= limit,
            "UNSAFE_INPUT_FILE"
        )

        raw = f.read(limit + 1)

        need(
            0 < len(raw) <= limit,
            "INPUT_SIZE_LIMIT"
        )

        end = os.fstat(f.fileno())

        need(
            (s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            ==
            (end.st_size, end.st_mtime_ns, end.st_ctime_ns),
            "INPUT_CHANGED_DURING_READ"
        )

        return raw

def write_private(path, raw):
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())

    os.chmod(path, 0o600)

def verify_bundle(raw, loader):
    offset = loader.CERT_SIZE + loader.SIG_SIZE

    need(len(raw) > offset, "BUNDLE_SIZE")

    cert = raw[:loader.CERT_SIZE]
    sig = raw[loader.CERT_SIZE:offset]
    payload = raw[offset:]

    loader.verify_supplement_signature(
        payload, cert, sig
    )

    return payload

def cycle():

    need(os.geteuid() == 0, "ROOT_REQUIRED")

    need(
        sha(RUNNER.read_bytes()) == RUNNER_PIN,
        "RUNNER_PIN"
    )

    prod_before = pins(PRODUCTION)
    runner_before = sha(PRODUCTION_RUNNER.read_bytes())
    release_before = pins(RELEASE)

    v = runpy.run_path(
        str(RUNNER),
        run_name="signed_importer"
    )

    forward, core, loader = v["load_components"](RELEASE)

    old = v["load_signed_forward_state"](
        RELEASE, loader
    )

    base = loader.load_combined_registry(
        RELEASE / "registry"
    )

    anchors = forward.load_chain(
        RELEASE / "forward",
        old["head_sha256"],
        old["sequence"],
        base,
        loader
    )

    need(
        len(anchors) == old["trusted_reference_count"],
        "OLD_REFERENCE_COUNT"
    )

    before = v["collect"](ROOT, RELEASE)

    need(
        not any(
            r["case_id"].startswith("KB13_SYSTEM_")
            for r in before
        ),
        "BASELINE_SYSTEM_ERROR"
    )

    seq = old["sequence"] + 1

    ready_path = INBOX / f"ready-{seq:03d}.json"

    print("CURRENT_SEQUENCE=" + str(old["sequence"]))
    print("EXPECTED_SEQUENCE=" + str(seq))

    if not ready_path.exists():
        print("IMPORTER_RESULT=WAITING_FOR_SIGNED_BATCH")
        return

    import pwd

    owner = pwd.getpwnam("datn-forward").pw_uid

    ready_raw = safe_read(
        ready_path, 65536, owner
    )

    ready = forward.parse(ready_raw)

    fields = {
        "schema",
        "sequence",
        "previous_sequence",
        "pending_sha256",
        "previous_state_sha256",
        "forward_bundle",
        "forward_bundle_sha256",
        "forward_bundle_size",
        "state_bundle",
        "state_bundle_sha256",
        "state_bundle_size",
        "trusted_reference_count",
        "created_at_utc",
        "staging_only"
    }

    need(
        type(ready) is dict and set(ready) == fields,
        "READY_SCHEMA"
    )

    need(
        ready["schema"] == "DATN_FORWARD_TRANSPORT_V1"
        and type(ready["sequence"]) is int
        and ready["sequence"] == seq
        and type(ready["previous_sequence"]) is int
        and ready["previous_sequence"] == old["sequence"]
        and ready["staging_only"] is True,
        "READY_POLICY"
    )

    for field in (
        "pending_sha256",
        "previous_state_sha256",
        "forward_bundle_sha256",
        "state_bundle_sha256"
    ):
        need(
            forward.digest(ready[field]),
            "READY_DIGEST"
        )

    need(
        ready["forward_bundle"]
        == ready["forward_bundle_sha256"] + ".bundle",
        "FORWARD_FILENAME"
    )

    need(
        ready["state_bundle"]
        == f"forward-state-{seq:03d}.bundle",
        "STATE_FILENAME"
    )

    old_raw = (RELEASE / "forward-state.bundle").read_bytes()

    need(
        sha(old_raw) == ready["previous_state_sha256"],
        "PREVIOUS_STATE_MISMATCH"
    )

    pending = safe_read(
        PENDING, forward.MAX, 0
    )

    need(
        sha(pending) == ready["pending_sha256"],
        "PENDING_HASH_MISMATCH"
    )

    print("READY_RECEIPT=PASS")

    print("\n========== SIGNED BUNDLES ==========")

    forward_raw = safe_read(
        INBOX / ready["forward_bundle"],
        MAX_BUNDLE,
        owner
    )

    state_raw = safe_read(
        INBOX / ready["state_bundle"],
        MAX_BUNDLE,
        owner
    )

    need(
        sha(forward_raw) == ready["forward_bundle_sha256"]
        and len(forward_raw) == ready["forward_bundle_size"],
        "FORWARD_TRANSPORT_MISMATCH"
    )

    need(
        sha(state_raw) == ready["state_bundle_sha256"]
        and len(state_raw) == ready["state_bundle_size"],
        "STATE_TRANSPORT_MISMATCH"
    )

    payload = verify_bundle(forward_raw, loader)
    state_payload = verify_bundle(state_raw, loader)

    print("FORWARD_SIGNATURE=PASS")
    print("STATE_SIGNATURE=PASS")

    need(
        payload == pending,
        "SIGNED_PAYLOAD_NOT_ORIGINAL_PENDING"
    )

    print("SIGNED_PENDING_MATCH=PASS")

    new_entries = forward.parse_batch(
        payload,
        old["head_sha256"],
        seq,
        anchors
    )

    batch = forward.parse(payload)

    need(
        batch["signing_policy"]
        == "AUTOMATED_POLICY_VALIDATED",
        "AUTO_POLICY_REQUIRED"
    )

    need(
        1 <= len(new_entries) <= 20,
        "BATCH_ENTRY_LIMIT"
    )

    new_state = forward.parse(state_payload)

    expected_inventory = sorted(
        old["bundle_inventory"] +
        [ready["forward_bundle"]]
    )

    need(
        new_state["sequence"] == seq
        and new_state["head_sha256"] == sha(forward_raw)
        and new_state["bundle_inventory"] == expected_inventory
        and new_state["trusted_reference_count"]
            == len(anchors) + len(new_entries)
        and ready["trusted_reference_count"]
            == new_state["trusted_reference_count"],
        "STATE_EXTENSION_MISMATCH"
    )

    print("CHAIN_EXTENSION=PASS")
    print("NEW_ENTRIES=" + str(len(new_entries)))

    print("\n========== EVIDENCE REVALIDATION ==========")

    hm = v["load_hmac_module"]()
    legacy = v["load_legacy_policy"](hm)

    evidence_before = {}

    for case, entry in new_entries.items():

        need(
            case not in legacy
            and case not in (forward.HOLD, forward.TAMPER),
            "LEGACY_OR_HELD_CASE"
        )

        directory = ROOT / case

        evidence_before[case] = pins(directory)

        result = hm.verify_case(
            directory,
            case,
            v["HMAC_KEY_PATH"]
        )

        need(
            result["result"] == "PASS"
            and result["hmac_status"] == "MATCH"
            and result["evidence_status"] == "MATCH"
            and result["manifest_sha256"]
                == entry["manifest_sha256"]
            and result["actual_sha256"]
                == entry["evidence_sha256"]
            and result["actual_size"]
                == entry["evidence_size"],
            "CURRENT_EVIDENCE_MISMATCH"
        )

        print("EVIDENCE_REVALIDATED=" + case)

    print("\n========== STAGING IMPORT ==========")

    candidate = Path(tempfile.mkdtemp(
        prefix=f"import-{seq:03d}-",
        dir=WORKDIR
    ))

    release = candidate / "datn-verifier-v3"

    shutil.copytree(RELEASE, release)

    write_private(
        release / "forward" / ready["forward_bundle"],
        forward_raw
    )

    (release / "forward-state.bundle").unlink()

    write_private(
        release / "forward-state.bundle",
        state_raw
    )

    checked_state = v["load_signed_forward_state"](
        release, loader
    )

    checked_anchors = forward.load_chain(
        release / "forward",
        checked_state["head_sha256"],
        checked_state["sequence"],
        base,
        loader
    )

    need(
        len(checked_anchors)
        == new_state["trusted_reference_count"],
        "FINAL_REFERENCE_COUNT"
    )

    need(
        all(
            checked_anchors.get(case) == entry
            for case, entry in anchors.items()
        ),
        "HISTORICAL_REFERENCE_CHANGED"
    )

    print(
        "HISTORICAL_REFERENCES_UNCHANGED="
        + str(len(anchors))
    )

    after = v["collect"](ROOT, release)

    need(
        not any(
            r["case_id"].startswith("KB13_SYSTEM_")
            for r in after
        ),
        "CANDIDATE_SYSTEM_ERROR"
    )

    before_map = normalize(before)
    after_map = normalize(after)

    need(
        set(before_map) == set(after_map),
        "CASE_INVENTORY_CHANGED_RETRY_REQUIRED"
    )

    for case in new_entries:

        old_row = before_map[case]
        new_row = after_map[case]

        need(
            old_row["result"] == "ERROR"
            and new_row["result"] == "PASS"
            and new_row["anchor_status"] == "MATCH"
            and new_row["hmac_result"] == "PASS"
            and new_row["reference_policy"] == "SIGNED_FORWARD",
            "TARGET_VERIFICATION_FAILED"
        )

        print("TARGET_CASE=" + case)
        print("BEFORE_RESULT=" + old_row["result"])
        print("AFTER_RESULT=" + new_row["result"])
        print("HMAC_RESULT=" + new_row["hmac_result"])
        print("ANCHOR_STATUS=" + new_row["anchor_status"])

    non_target = set(before_map) - set(new_entries)

    need(
        all(
            before_map[case] == after_map[case]
            for case in non_target
        ),
        "NON_TARGET_REGRESSION"
    )

    print("NON_TARGET_UNCHANGED=" + str(len(non_target)))

    print("\n========== FINAL SAFETY ==========")

    need(
        pins(PRODUCTION) == prod_before,
        "PRODUCTION_RELEASE_CHANGED"
    )

    need(
        sha(PRODUCTION_RUNNER.read_bytes()) == runner_before,
        "PRODUCTION_RUNNER_CHANGED"
    )

    need(
        pins(RELEASE) == release_before,
        "ORIGINAL_STAGING_CHANGED"
    )

    for case, expected in evidence_before.items():
        need(
            pins(ROOT / case) == expected,
            "ORIGINAL_EVIDENCE_CHANGED"
        )

    receipt = {
        "schema": "DATN_FORWARD_IMPORT_RECEIPT_V1",
        "sequence": seq,
        "candidate_release": str(release),
        "forward_sha256": sha(forward_raw),
        "state_sha256": sha(state_raw),
        "ready_sha256": sha(ready_raw),
        "pending_sha256": sha(pending),
        "trusted_reference_count": len(checked_anchors),
        "target_cases": sorted(new_entries),
        "before_counts": dict(Counter(
            r["result"] for r in before
        )),
        "after_counts": dict(Counter(
            r["result"] for r in after
        )),
        "non_target_unchanged": len(non_target),
        "production_modified": False
    }

    out = candidate / "import-receipt.json"

    write_private(
        out,
        json.dumps(receipt, indent=2).encode("utf-8")
    )

    print("BEFORE_COUNTS=" + json.dumps(receipt["before_counts"]))
    print("AFTER_COUNTS=" + json.dumps(receipt["after_counts"]))
    print("CANDIDATE_RELEASE=" + str(release))
    print("IMPORT_RECEIPT=" + str(out))
    print("IMPORT_RECEIPT_SHA256=" + sha(out.read_bytes()))
    print("TRUSTED_REFERENCES=" + str(len(checked_anchors)))
    print("PRODUCTION_MODIFIED=NO")
    print("EVIDENCE_MODIFIED=NO")
    print("IMPORTER_RESULT=STAGING_IMPORT_PASS")

def main():

    os.umask(0o077)

    fd = os.open(
        WORKDIR / "importer.lock",
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
        0o600
    )

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cycle()
    finally:
        os.close(fd)

if __name__ == "__main__":
    main()
