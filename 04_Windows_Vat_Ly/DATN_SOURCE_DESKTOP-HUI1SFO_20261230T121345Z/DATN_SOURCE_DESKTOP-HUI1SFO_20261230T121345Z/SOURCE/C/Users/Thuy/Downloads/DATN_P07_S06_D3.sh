#!/usr/bin/env bash
set -euo pipefail
# DATN P07_S06_D3 - P05/P18 regression, synthetic fixtures + bounded read-only inventory.
# No production installation, services, API calls or secret access.
if [[ "$(hostname -s)" != wazuh-server ]]; then
    echo 'ABORT=WRONG_MACHINE' >&2
    exit 1
fi
sudo /usr/bin/unshare --net -- /usr/bin/python3 -I -S -B - <<'PY'
import os
import sys
import ast
import stat
import json
import hmac
import gzip
import copy
import types
import socket
import hashlib
import tempfile
import sysconfig
import inspect
from pathlib import Path
from datetime import datetime, timedelta, timezone

# ==================================================
# 1. SAFETY
# ==================================================

if socket.gethostname().split(".")[0] != "wazuh-server":
    raise SystemExit("ABORT=WRONG_MACHINE")
if os.geteuid() != 0:
    raise SystemExit("ABORT=ROOT_REQUIRED")

os.umask(0o077)

print("========== 1. SAFETY ==========")
print("MODE=P07_S06_D3")
print("PARENT_D2_R2_PIN=6abf30a4e82ff472f1041bb9fa03c28f6921f18fa4b01ad0c793434c88f2b69c")
print("UTC_NOW=" + datetime.now(timezone.utc).isoformat())
print("NETWORK_NAMESPACE=ISOLATED")
print("PRODUCTION_WRITE=NO")
print("SECRET_FILES_READ=NO")

base = Path("/opt/datn/syn-ai-incident")
stage = Path("/root/datn-p07-behavior-zj2hsx97")

original = base / "datn_syn_ai_incident_worker_v3.py"

candidate = (
    stage / "datn_syn_ai_incident_worker_v3_p07_staging.py"
)

pins = {
    original:
        "fcd85fa3b0041c01e0b24f73132034109f1e2d0233e714d7bd28e73f45dd43ca",

    base / "p05/datn_syn_behavior_gate_v1.py":
        "b858a4a8e92e7778c72f9946e6105f818f36de6b6de1ffdddd6e7f2e63ac1d2a",

    base / "p05/datn_syn_history_reader_v1.py":
        "cf8d5b20a89ca381f8f39de58e7468fd95fc25cdd17f0225538f11aaba2a8824",

    base / "p05/datn_syn_behavior_runtime_v1.py":
        "07b96621aa65f87f00b7a9ea288793adf421110ff4e6dc22ee7337f26d10fcb1",

    stage / "datn_behavior_gate_v2.py":
        "9b6f8995e8d269f491e45212610fde75b41036b83b910b3e6af3f3fd03135daf",

    stage / "datn_behavior_gate_v2_1.py":
        "9a52da6436726f26abcf99a24598eb61d56c3ead3a891bd99ff34680730f18df",

    stage / "datn_behavior_history_reader_v2.py":
        "e3e5021d5f42fdf98bb37d61634937f0b78e98b5d816dac6a89aa3badec2fad9",

    stage / "datn_behavior_runtime_v2_core.py":
        "4aa60242c3e8105c752de1714c75de2fb3faa57d2aefaa59280076be4e87d333",

    stage / "datn_behavior_runtime_v2.py":
        "dc501c9286115987edede113324a5dae338a19757f6971675b30afd8af408a0a",

    candidate:
        "8fb78bcf7e65faf35574bc56a145060e93b4356513f342a8a87ff2efd63942b4"
}

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def check_pins():
    for path, expected in pins.items():
        st = path.lstat()

        require(
            path.resolve() == path
            and stat.S_ISREG(st.st_mode)
            and st.st_uid == 0
            and st.st_nlink == 1
            and st.st_mode & 0o077 == 0,
            "UNSAFE_BASELINE:" + str(path)
        )

        require(
            sha(path.read_bytes()) == expected,
            "BASELINE_MISMATCH:" + str(path)
        )

        print(path.name + "=PASS")

print("\n========== 2. BASELINE PINS ==========")

check_pins()

st = stage.lstat()

require(
    stage.resolve() == stage
    and stat.S_ISDIR(st.st_mode)
    and st.st_uid == 0
    and st.st_mode & 0o077 == 0,
    "UNSAFE_STAGING_DIRECTORY"
)

print("BASELINE_PINS=10/10")

# ==================================================
# 3. VERIFY ACTUAL SOURCE CONTRACTS
# ==================================================

print("\n========== 3. SOURCE CONTRACTS ==========")

original_raw = original.read_bytes()
candidate_raw = candidate.read_bytes()
require(sha(original_raw) == pins[original] and sha(candidate_raw) == pins[candidate],
        "WORKER_SOURCE_PIN_RECHECK_FAILED")
original_source = original_raw.decode("utf-8")
candidate_source = candidate_raw.decode("utf-8")

original_tree = ast.parse(original_source)
candidate_tree = ast.parse(candidate_source)

required_functions = {
    "process_case",
    "_p18_age_prior_process",
    "verify_case",
    "_p05_check_decision",
    "prepare_anchor",
    "deliver_once",
    "rate_allowed"
}

for name in sorted(required_functions):
    nodes = [
        item for item in candidate_tree.body
        if isinstance(item, ast.FunctionDef)
        and item.name == name
    ]

    require(bool(nodes), "MISSING_FUNCTION:" + name)

    node = nodes[-1]

    print(
        "FUNCTION=" + name
        + "(" + ast.unparse(node.args) + ")"
    )

# D2_A: sender(anchor) is called as a statement. Success means
# no exception; original mock_send has an implicit None return.
def final_function(tree, name):
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name == name]
    require(bool(nodes), "MISSING_FUNCTION:" + name)
    return nodes[-1]

for name in ("deliver_once", "rate_allowed", "_p18_legacy_source_identity",
             "_p18_source_identity_from_log", "_p18_age_prior_anchor",
             "_p18_anchor_source_guard", "_p18_prior_anchor_source_guard"):
    require(
        ast.dump(final_function(original_tree, name), include_attributes=False)
        == ast.dump(final_function(candidate_tree, name), include_attributes=False),
        "SOURCE_CONTRACT_CHANGED:" + name
    )

mock_nodes = [n for n in ast.walk(original_tree)
              if isinstance(n, ast.FunctionDef) and n.name == "mock_send"]
require(len(mock_nodes) == 1, "UNEXPECTED_ORIGINAL_SMTP_MOCK")
require(
    not any(isinstance(n, ast.Return) and n.value is not None
            and not (isinstance(n.value, ast.Constant) and n.value.value is None)
            for n in ast.walk(mock_nodes[0])),
    "UNEXPECTED_SMTP_MOCK_RETURN_CONTRACT"
)
sender_statements = [
    n for n in ast.walk(final_function(candidate_tree, "deliver_once"))
    if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
    and isinstance(n.value.func, ast.Name) and n.value.func.id == "sender"
]
require(len(sender_statements) == 1
        and ast.unparse(sender_statements[0].value) == "sender(anchor)",
        "SMTP_SENDER_CALL_CONTRACT_CHANGED")
anchor_keys = {
    "CASE_ID", "ALERT_ID", "EVIDENCE_ALERT_ID",
    "SOURCE_IDENTITY_MODE", "CONTENT_WITHOUT_ID_SHA256",
    "EVIDENCE_ID_SOURCE_LINE_SHA256", "SOURCE_LINE_SHA256",
    "EVIDENCE_SHA256", "EVIDENCE_MANIFEST_SHA256",
    "AI_REPORT_SHA256", "PACKAGE_MANIFEST_SHA256"
}
require(any(
    isinstance(n, ast.Set)
    and all(isinstance(v, ast.Constant) and isinstance(v.value, str)
            for v in n.elts)
    and {v.value for v in n.elts} == anchor_keys
    for n in ast.walk(mock_nodes[0])),
    "SMTP_ANCHOR_FIELDS_CHANGED")
print("ORIGINAL_SMTP_MOCK_RETURN=None")
print("SMTP_MOCK_CONTRACT=PASS")

def advisory_template(node, data_arg, data):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        return [advisory_template(x, data_arg, data) for x in node.elts]
    if isinstance(node, ast.Dict):
        require(all(isinstance(k, ast.Constant) and isinstance(k.value, str)
                    for k in node.keys), "UNSUPPORTED_ADVISORY_TEMPLATE")
        return {k.value: advisory_template(v, data_arg, data)
                for k, v in zip(node.keys, node.values)}
    if (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
            and node.value.id == data_arg and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)):
        return copy.deepcopy(data[node.slice.value])
    raise ValueError("UNSUPPORTED_ADVISORY_TEMPLATE_EXPRESSION")

advisory_templates = []
for parent in original_tree.body:
    if not isinstance(parent, ast.FunctionDef) or parent.name != "mail_selftest":
        continue
    for node in ast.walk(parent):
        if not isinstance(node, ast.FunctionDef) or node is parent:
            continue
        if not node.name.lower().startswith(("mock", "fake", "stub")):
            continue
        if len(node.args.args) != 2:
            continue
        for ret in ast.walk(node):
            if not isinstance(ret, ast.Return) or not isinstance(ret.value, ast.Dict):
                continue
            keys = {k.value for k in ret.value.keys if isinstance(k, ast.Constant)
                    and isinstance(k.value, str)}
            if {"case_id", "evidence_sha256"} <= keys:
                advisory_templates.append((ret.value, node.args.args[1].arg))
print("ORIGINAL_ADVISORY_TEMPLATE_COUNT=" + str(len(advisory_templates)))

# Resolve schema from the actual original state dictionaries (literal or
# module-level literal symbol), never from a live state.json.
literal_constants = {}
for node in original_tree.body:
    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
        for target in node.targets:
            if isinstance(target, ast.Name):
                literal_constants[target.id] = node.value.value

schemas = set()
unresolved_schema = False
for node in ast.walk(original_tree):
    if not isinstance(node, ast.Dict):
        continue
    entries = {k.value: v for k, v in zip(node.keys, node.values)
               if isinstance(k, ast.Constant) and isinstance(k.value, str)}
    if not {"schema", "activated_at_utc", "attempts"} <= entries.keys():
        continue
    value = entries["schema"]
    resolved = (value.value if isinstance(value, ast.Constant)
                else literal_constants.get(value.id) if isinstance(value, ast.Name)
                else None)
    if isinstance(resolved, str):
        schemas.add(resolved)
    else:
        unresolved_schema = True
require(len(schemas) <= 1, "AMBIGUOUS_STATE_SCHEMA")
require(bool(schemas) or not unresolved_schema, "UNRESOLVED_STATE_SCHEMA")
state_schema = next(iter(schemas), None)
print("STATE_SCHEMA=" + (state_schema or "NO_LITERAL_SCHEMA_FOUND"))

# Direct indexed state keys must include the audited process contract.
state_read_keys = set()
for name in ("process_case", "_p18_age_prior_process", "rate_allowed"):
    for n in ast.walk(final_function(candidate_tree, name)):
        if (isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name)
                and n.value.id == "state" and isinstance(n.slice, ast.Constant)
                and isinstance(n.slice.value, str)):
            state_read_keys.add(n.slice.value)
print("STATE_INDEXED_KEYS=" + json.dumps(sorted(state_read_keys)))
print("P18_SOURCE_AND_ANCHOR_AST_UNCHANGED=PASS")
require({"excluded", "attempts", "activated_at_utc"} <= state_read_keys,
        "UNEXPECTED_STATE_CONTRACT")

# ==================================================
# 3B. Optional real-state inventory (read-only, aggregate only).
# No production verifier, key, report, evidence or mail functions run.
# This inventories—not authenticates—existing V1 or pending records.
# ==================================================
def literal_state_root():
    values = []
    for node in original_tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "STATE_ROOT" for t in node.targets):
            continue
        value = node.value
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                and value.func.id == "Path" and len(value.args) == 1
                and isinstance(value.args[0], ast.Constant)
                and isinstance(value.args[0].value, str)):
            values.append(value.args[0].value)
        elif isinstance(value, ast.Constant) and isinstance(value.value, str):
            values.append(value.value)
    require(len(set(values)) == 1, "STATE_ROOT_NOT_LITERAL_OR_AMBIGUOUS")
    out = Path(values[0])
    require(out.is_absolute() and out.resolve(strict=True) == out
            and any(out.is_relative_to(prefix) and out != prefix for prefix in
                    (Path("/var/lib"), Path("/opt/datn")))
            and "datn" in str(out).lower(), "STATE_ROOT_OUTSIDE_INVENTORY_SCOPE")
    st = out.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0, "UNSAFE_STATE_ROOT")
    return out

def readonly_snapshot(path, cap):
    require(path.resolve(strict=True) == path, "INVENTORY_PATH_ALIAS")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0
                and before.st_nlink == 1 and before.st_size <= cap,
                "INVENTORY_UNSAFE_OR_TOO_LARGE")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw_bytes = stream.read(cap + 1)
        after = os.fstat(fd)
        fields = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                             st.st_ctime_ns)
        require(len(raw_bytes) == before.st_size and fields(before) == fields(after)
                and fields(after) == fields(path.lstat()), "INVENTORY_CHANGED_DURING_READ")
        return raw_bytes
    finally:
        os.close(fd)

def production_inventory():
    state_root = literal_state_root()
    state_file = state_root / "state.json"
    before = readonly_snapshot(state_file, 8 * 1024 * 1024)
    obj = json.loads(before)
    require(obj.get("schema") == state_schema and isinstance(obj.get("attempts"), dict),
            "INVENTORY_STATE_SCHEMA_MISMATCH")
    attempts = obj["attempts"]
    pending = [cid for cid, item in attempts.items()
               if isinstance(item, dict) and item.get("status") == "AI_REPORT_VERIFIED"
               and item.get("email_status") == "PENDING"]
    decisions = state_root / "behavior-decisions"
    v1 = 0
    other = 0
    count = 0
    pending_v1 = 0
    if decisions.exists():
        require(decisions.resolve(strict=True) == decisions and decisions.is_dir(),
                "INVENTORY_UNSAFE_DECISION_DIRECTORY")
        for file in decisions.iterdir():
            if file.suffix != ".json":
                continue
            count += 1
            require(count <= 512, "INVENTORY_CASE_LIMIT")
            require(file.name.startswith("KB13_"), "INVENTORY_UNEXPECTED_DECISION_NAME")
            item = json.loads(readonly_snapshot(file, 1024 * 1024))
            if item.get("schema") == "DATN_SYN_BEHAVIOR_DECISION_V1":
                v1 += 1
                pending_v1 += file.stem in pending
            else:
                other += 1
    require(before == readonly_snapshot(state_file, 8 * 1024 * 1024),
            "INVENTORY_STATE_CHANGED_DURING_SCAN")
    print("HISTORICAL_INVENTORY=" + json.dumps({
        "state_attempts": len(attempts), "pending_email": len(pending),
        "decision_files": count, "v1_schema_files": v1,
        "other_schema_files": other, "pending_with_v1_filename": pending_v1,
        "authentication": "NOT_PERFORMED", "identifiers_printed": False
    }, sort_keys=True))
    return "READ_ONLY_COMPLETE"

try:
    inventory_status = production_inventory()
except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError) as exc:
    # No broad filesystem discovery or fallback reads when path/schema is unknown.
    print("HISTORICAL_INVENTORY_REVIEW=" + type(exc).__name__ + ":" + (str(exc) if isinstance(exc, RuntimeError) else "READ_OR_SCHEMA_ERROR"))
    inventory_status = "REVIEW"
print("HISTORICAL_INVENTORY_STATUS=" + inventory_status)

# ==================================================
# 4. EXTRA ISOLATION GUARDS
# ==================================================

print("\n========== 4. TEST ISOLATION ==========")

guard = {"root": None, "violations": []}
stdlib = Path(sysconfig.get_paths()["stdlib"]).resolve()

def path_of(value, dir_fd=None):
    if isinstance(value, int):
        return Path(os.readlink("/proc/self/fd/" + str(value))).resolve()
    path = Path(os.fsdecode(value))
    if not path.is_absolute() and dir_fd not in (None, -1):
        path = path_of(dir_fd) / path
    return path.resolve()

def inside_test(value, dir_fd=None):
    return path_of(value, dir_fd).is_relative_to(guard["root"])

def violation(reason):
    guard["violations"].append(reason)
    raise RuntimeError(reason)

def hardlink_path(value, dir_fd):
    """Validate the lexical pathname, not merely its resolved target.
    Never follow a symlink; validate explicit directory descriptors too.
    """
    root = guard["root"]
    try:
        if isinstance(value, int):
            raise ValueError("FD_NOT_PATH")
        if dir_fd not in (None, -1, -100):
            if not isinstance(dir_fd, int) or dir_fd < 0:
                raise ValueError("BAD_DIR_FD")
            fd_info = os.fstat(dir_fd)
            if not stat.S_ISDIR(fd_info.st_mode):
                raise ValueError("DIR_FD_NOT_DIRECTORY")
            fd_path = Path(os.readlink("/proc/self/fd/" + str(dir_fd)))
            if (not fd_path.is_absolute() or not fd_path.is_relative_to(root)
                    or fd_path.resolve(strict=True) != fd_path):
                raise ValueError("DIR_FD_OUTSIDE_OR_ALIAS")
            path_info = fd_path.lstat()
            if (fd_info.st_dev, fd_info.st_ino) != (path_info.st_dev, path_info.st_ino):
                raise ValueError("DIR_FD_IDENTITY_MISMATCH")
        else:
            fd_path = Path.cwd()

        path = Path(os.fsdecode(value))
        if ".." in path.parts:
            raise ValueError("PATH_TRAVERSAL")
        if not path.is_absolute():
            path = fd_path / path
        if path == root or not path.is_relative_to(root):
            raise ValueError("OUTSIDE_FIXTURE")
        # Validate all existing components including the fixture root, and
        # require directories for all parents; missing leaf is allowed.
        current = root
        root_info = current.lstat()
        if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.geteuid()
                or root_info.st_mode & 0o077 or current.resolve(strict=True) != current):
            raise ValueError("UNSAFE_FIXTURE_ROOT")
        parts = path.relative_to(root).parts
        for index, part in enumerate(parts):
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                if index != len(parts) - 1:
                    raise ValueError("MISSING_PARENT")
                break
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("SYMLINK_COMPONENT")
            if index != len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise ValueError("NON_DIRECTORY_PARENT")
        return path
    except (OSError, ValueError, TypeError) as exc:
        violation("D2_HARDLINK_PATH_REJECTED:" + type(exc).__name__ + ":" + str(exc))

def audit_hardlink(args):
    if len(args) != 4:
        violation("D2_HARDLINK_UNKNOWN_SIGNATURE")
    source = hardlink_path(args[0], args[2])
    target = hardlink_path(args[1], args[3])
    try:
        info = source.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise ValueError("UNSAFE_SOURCE_INODE")
        # Refuse an existing unsafe destination. os.link itself will fail
        # atomically with EEXIST for an existing safe regular destination.
        if target.exists():
            dst = target.lstat()
            if (not stat.S_ISREG(dst.st_mode) or dst.st_uid != os.geteuid()
                    or dst.st_nlink != 1 or dst.st_mode & 0o077):
                raise ValueError("UNSAFE_DESTINATION_INODE")
    except (OSError, ValueError) as exc:
        violation("D2_HARDLINK_INODE_REJECTED:" + str(exc))

def audit(action, args):
    if guard["root"] is None:
        return

    if (action.startswith(("socket.", "ctypes."))
        or action in {"subprocess.Popen", "os.system", "os.posix_spawn",
                      "os.exec", "os.fork", "os.forkpty", "os.chdir",
                      "os.symlink", "os.kill", "os.killpg"}):
        violation("D2_EXTERNAL_ACTION_BLOCKED:" + action)

    if action == "os.link":
        audit_hardlink(args)
        return

    if action == "open":
        name, mode, flags = args[:3]
        path = path_of(name)
        writing = bool(flags is not None and flags & (
            os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
            | os.O_APPEND | getattr(os, "O_TMPFILE", 0) & ~os.O_DIRECTORY))
        if writing:
            if not inside_test(path):
                violation("D2_WRITE_OUTSIDE_TEST")
        elif not (path in pins or inside_test(path)
                  or path.is_relative_to(stdlib)):
            violation("D2_READ_OUTSIDE_TEST")

    # CPython audit events supply dir_fd for these filesystem operations.
    positions = {"os.remove": 1, "os.rmdir": 1, "os.mkdir": 2,
                 "os.chmod": 2, "os.chown": 3, "os.utime": 3,
                 "os.truncate": None, "os.setxattr": None,
                 "os.removexattr": None}
    if action in positions:
        pos = positions[action]
        fd = args[pos] if pos is not None and len(args) > pos else None
        if not inside_test(args[0], fd):
            violation("D2_MUTATION_OUTSIDE_TEST:" + action)
    if action == "os.rename":
        src_fd = args[2] if len(args) > 2 else None
        dst_fd = args[3] if len(args) > 3 else None
        if not (inside_test(args[0], src_fd) and inside_test(args[1], dst_fd)):
            violation("D2_MOVE_OUTSIDE_TEST")
    if action in {"os.listdir", "os.scandir"}:
        path = path_of(args[0] if args and args[0] is not None else os.getcwd())
        if not (inside_test(path) or path.is_relative_to(stdlib)):
            violation("D2_DIRECTORY_READ_OUTSIDE_TEST")



sys.addaudithook(audit)

print("AUDIT_NETWORK_GUARD=ENABLED")
print("AUDIT_FILESYSTEM_GUARD=ENABLED")
print("AUDIT_HARDLINK_POLICY=FIXTURE_ONLY_NO_SYMLINK_NO_SHARED_SOURCE")

def hardlink_selftest(test_parent):
    # Actual kernel link operations, all disposable. The "outside" target
    # is a separate controlled sibling fixture, NEVER a production path.
    count = 0
    with tempfile.TemporaryDirectory(prefix="p07-s06-d2-r2-guard-",
                                     dir=test_parent) as work:
        parent = Path(work)
        inside = parent / "inside"
        outside = parent / "outside"
        inside.mkdir(mode=0o700)
        outside.mkdir(mode=0o700)
        (inside / "sub").mkdir(mode=0o700)
        (inside / "source").write_bytes(b"synthetic-inside")
        (outside / "source").write_bytes(b"synthetic-outside")
        (inside / "alias_source").symlink_to(inside / "source")
        (inside / "alias_parent").symlink_to(inside / "sub", target_is_directory=True)
        (inside / "outside_parent").symlink_to(outside, target_is_directory=True)
        (inside / "alias_target").symlink_to(inside / "not-created")
        # A pre-existing hardlink with external alias is deliberately made
        # before activating the guard in this synthetic selftest only.
        os.link(outside / "source", inside / "shared")
        inside_fd = os.open(inside, os.O_RDONLY | os.O_DIRECTORY)
        outside_fd = os.open(outside, os.O_RDONLY | os.O_DIRECTORY)
        file_fd = os.open(inside / "source", os.O_RDONLY)
        guard["root"] = inside
        guard["violations"] = []
        try:
            def check(name, ok):
                nonlocal count
                require(ok, "HARDLINK_SELFTEST_FAILED:" + name)
                count += 1
                print(name + "=PASS")

            def denied(name, fn):
                before = len(guard["violations"])
                try:
                    fn()
                except RuntimeError:
                    require(len(guard["violations"]) == before + 1
                            and guard["violations"][-1].startswith("D2_HARDLINK_"),
                            "WRONG_GUARD_REJECTION:" + name)
                    # Consume only this known, deliberately triggered violation.
                    guard["violations"].pop()
                    check(name, True)
                else:
                    raise RuntimeError("UNEXPECTED_HARDLINK_ALLOWED:" + name)

            os.link(inside / "source", inside / "linked")
            check("HL01_INTERNAL_ABSOLUTE", os.path.samefile(inside / "source",
                                                            inside / "linked"))
            (inside / "linked").unlink()
            os.link("source", "sub/linked", src_dir_fd=inside_fd, dst_dir_fd=inside_fd)
            check("HL02_INTERNAL_DIR_FD", os.path.samefile(inside / "source",
                                                          inside / "sub/linked"))
            (inside / "sub/linked").unlink()
            denied("HL03_EXTERNAL_DESTINATION",
                   lambda: os.link(inside / "source", outside / "new"))
            denied("HL04_EXTERNAL_SOURCE",
                   lambda: os.link(outside / "source", inside / "new"))
            denied("HL05_EXTERNAL_DEST_DIR_FD",
                   lambda: os.link("source", "new", src_dir_fd=inside_fd,
                                   dst_dir_fd=outside_fd))
            denied("HL06_EXTERNAL_SOURCE_DIR_FD",
                   lambda: os.link("source", "new", src_dir_fd=outside_fd,
                                   dst_dir_fd=inside_fd))
            denied("HL07_SYMLINK_SOURCE",
                   lambda: os.link(inside / "alias_source", inside / "new"))
            denied("HL08_SYMLINK_DESTINATION",
                   lambda: os.link(inside / "source", inside / "alias_target"))
            denied("HL09_SYMLINK_PARENT_INTERNAL",
                   lambda: os.link(inside / "source", inside / "alias_parent/new"))
            denied("HL10_SYMLINK_PARENT_EXTERNAL",
                   lambda: os.link(inside / "source", inside / "outside_parent/new"))
            denied("HL11_TRAVERSAL",
                   lambda: os.link("source", "../outside/new", src_dir_fd=inside_fd,
                                   dst_dir_fd=inside_fd))
            denied("HL12_SHARED_SOURCE_INODE",
                   lambda: os.link(inside / "shared", inside / "new"))
            denied("HL13_NON_DIRECTORY_FD",
                   lambda: os.link("source", "new", src_dir_fd=file_fd,
                                   dst_dir_fd=inside_fd))
            check("HL14_NO_UNEXPECTED_FILES",
                  not (inside / "new").exists()
                  and not (outside / "new").exists()
                  and not (inside / "sub/new").exists()
                  and (inside / "source").stat().st_nlink == 1
                  and (outside / "source").stat().st_nlink == 2
                  and not (inside / "not-created").exists())
            require(not guard["violations"], "UNEXPECTED_GUARD_VIOLATIONS")
        finally:
            guard["root"] = None
            os.close(file_fd)
            os.close(outside_fd)
            os.close(inside_fd)
    require(not parent.exists(), "GUARD_FIXTURE_CLEANUP_FAILED")
    return count

try:
    hardlink_checks = hardlink_selftest(stage)
    require(hardlink_checks == 14, "INCOMPLETE_HARDLINK_SELFTEST")
except Exception:
    print("HARDLINK_GUARD_PREFLIGHT=FAIL")
    check_pins()
    print("BASELINE_RECHECK=10/10")
    raise
print("HARDLINK_GUARD_TESTS_PASSED=14/14")

# ==================================================
# 5. TEST HELPERS
# ==================================================

module_names = [
    "datn_syn_behavior_gate_v1",
    "datn_syn_history_reader_v1",
    "datn_syn_behavior_runtime_v1",
    "datn_behavior_gate_v2_1",
    "datn_behavior_history_reader_v2",
    "datn_behavior_runtime_v2_core",
    "datn_behavior_runtime_v2"
]

def clear_modules():
    for name in reversed(module_names):
        sys.modules.pop(name, None)

def raw(row):
    return json.dumps(
        row, sort_keys=True
    ).encode() + b"\n"

def make_ssh(n, when, ip):
    return {
        "id": str(int(when.timestamp())) + "." + str(n),
        "timestamp": when.isoformat(),
        "agent": {"id": "002"},
        "rule": {"id": "5760"},
        "location": "journald",
        "decoder": {"name": "sshd"},
        "data": {
            "srcip": ip,
            "srcport": str(40000 + n)
        },
        "full_log": (
            f"Failed password for testuser from {ip} "
            f"port {40000+n} ssh2"
        )
    }

def make_syn(n, when, ip):
    native = {
        "timestamp": when.isoformat(),
        "event_type": "alert",
        "src_ip": ip,
        "alert": {"signature_id": 1000002}
    }

    return {
        "id": str(int(when.timestamp())) + "." + str(n),
        "timestamp": when.isoformat(),
        "agent": {"id": "002"},
        "rule": {"id": "100201", "level": 10},
        "location": "/var/log/suricata/eve.json",
        "decoder": {"name": "json"},
        "data": {
            "src_ip": ip,
            "alert": {"signature_id": "1000002"}
        },
        "full_log": json.dumps(native)
    }

def load_legacy_modules():
    for name in module_names[:3]:
        path = base / "p05" / (name + ".py")
        content = path.read_bytes()

        require(
            sha(content) == pins[path],
            "LEGACY_MODULE_PIN_MISMATCH"
        )

        require(name not in sys.modules, "MODULE_CONFLICT")

        module = types.ModuleType(name)
        module.__file__ = str(path)

        sys.modules[name] = module

        exec(
            compile(content, str(path), "exec"),
            module.__dict__
        )

    return sys.modules["datn_syn_behavior_runtime_v1"]

results = []
fixture_roots = []

# ==================================================
# 6. EXECUTE ONE ISOLATED CASE
# ==================================================

def run_case(
    label,
    pattern="mixed",
    fault=None,
    legacy_case=False,
    mail_mode=None,
    repeat_ai=False,
    rate_case=None,
    legacy_pending=None,
    alias_case=None,
    regression=None
):
    require(
        not any(name in sys.modules for name in module_names),
        "TEST_MODULE_STATE_CONFLICT"
    )

    with tempfile.TemporaryDirectory(
        prefix="p07-s06-d3-" + label + "-",
        dir=stage
    ) as directory:

        root = Path(directory)
        fixture_roots.append(root)

        evidence_root = root / "evidence"
        evidence_root.mkdir(mode=0o700)

        (root / "reports").mkdir(mode=0o700)

        guard["violations"] = []
        guard["root"] = root

        try:
            ns = {
                "__name__": "p07_d2_worker_test",
                "__file__": str(candidate)
            }

            exec(
                compile(
                    candidate_source,
                    str(candidate),
                    "exec"
                ),
                ns
            )

            # Keep a deterministic same-day history window even near midnight.
            # Pass the same clock to Worker and its injected callbacks.
            now = datetime.now(timezone.utc).replace(hour=12, minute=0,
                                                      second=0, microsecond=0)
            if alias_case is not None:
                now = now.replace(hour=0, minute=0, second=10)
            ns["utc"] = lambda: now
            archive_root = root / "independent-archives"
            if alias_case is not None:
                archive_root.mkdir(mode=0o700)
            ns["P18_CLOSED_ARCHIVE_ROOT"] = str(archive_root if alias_case else root)
            created = now - timedelta(seconds=20)
            collected = created + timedelta(seconds=2)
            verified = created + timedelta(seconds=3)
            cutoff = now - timedelta(hours=1)

            case_id = (
                "KB13_"
                + created.strftime("%Y%m%dT%H%M%SZ")
                + "_"
                + hashlib.sha256(
                    label.encode()
                ).hexdigest()[:8]
            )

            require(
                ns["CASE_PATTERN"].fullmatch(case_id),
                "SYNTHETIC_CASE_ID_PATTERN_MISMATCH"
            )

            case = evidence_root / case_id
            case.mkdir(mode=0o700)

            ip = "192.0.2.10"

            event = make_syn(100, created, ip)

            early = {
                "id": str(int((created - timedelta(seconds=610)).timestamp())) + ".900",
                "timestamp": (
                    created - timedelta(seconds=610)
                ).isoformat(),
                "agent": {"id": "002"},
                "rule": {"id": "999999"}
            }

            # Missing coverage uses valid JSON and an exact, unique current
            # source, but no record at/before the start of its 600s window.
            rows = [] if fault == "coverage_gap" else [early]

            if pattern == "mixed":
                rows += [
                    make_ssh(
                        1,
                        created - timedelta(seconds=30),
                        ip
                    ),
                    make_ssh(
                        2,
                        created - timedelta(seconds=10),
                        ip
                    )
                ]

            elif pattern == "syn":
                rows += [
                    make_syn(
                        1,
                        created - timedelta(seconds=30),
                        ip
                    ),
                    make_syn(
                        2,
                        created - timedelta(seconds=10),
                        ip
                    )
                ]

            elif pattern == "duplicate":
                duplicate = copy.deepcopy(event)
                duplicate["id"] = event["id"].split(".")[0] + ".101"

                rows += [
                    make_ssh(
                        1,
                        created - timedelta(seconds=30),
                        ip
                    ),
                    make_ssh(
                        2,
                        created - timedelta(seconds=10),
                        ip
                    ),
                    duplicate
                ]

            elif pattern == "native_duplicate_unique_source":
                # P18 compares whole Wazuh alert content except ID. Give the
                # prior alert a different outer timestamp and alert ID, while
                # preserving the identical Suricata native payload. V2 should
                # recognize the duplicate only AFTER P18 accepts the source.
                duplicate = copy.deepcopy(event)
                previous = created - timedelta(seconds=1)
                duplicate["timestamp"] = previous.isoformat()
                duplicate["id"] = str(int(previous.timestamp())) + ".101"
                require(duplicate["full_log"] == event["full_log"]
                        and duplicate["id"] != event["id"]
                        and duplicate["timestamp"] != event["timestamp"],
                        "BAD_NATIVE_DUPLICATE_FIXTURE")
                rows += [
                    make_ssh(1, created - timedelta(seconds=30), ip),
                    make_ssh(2, created - timedelta(seconds=10), ip),
                    duplicate
                ]

            elif pattern != "single":
                raise RuntimeError("UNKNOWN_TEST_PATTERN")

            source_event = event
            archive_path = None
            archive_raw = None
            if alias_case is not None:
                # Real P18 identity reconciliation: actual source row retains the
                # full event content but has a distinct Wazuh ID. The displaced
                # evidence ID belongs to a different rule on the same agent.
                source_event = copy.deepcopy(event)
                source_event["id"] = event["id"].split(".")[0] + ".701"
                collision = copy.deepcopy(early)
                collision["id"] = event["id"]
                collision["timestamp"] = created.isoformat()
                rows.append(collision)
                month = ("Jan","Feb","Mar","Apr","May","Jun",
                         "Jul","Aug","Sep","Oct","Nov","Dec")[created.month - 1]
                archive_path = archive_root / str(created.year) / month / (
                    "ossec-archive-%02d.json.gz" % created.day)
                if alias_case != "missing":
                    archive_path.parent.mkdir(mode=0o700, parents=True)
                    archive_raw = raw(event)
                    archive_path.write_bytes(gzip.compress(archive_raw, mtime=0))
            rows.append(source_event)

            if fault == "source":
                rows[-1] = make_syn(
                    100, created - timedelta(seconds=1), ip
                )
                rows[-1]["id"] = event["id"]

            log = root / "alerts.json"

            log_content = b"".join(
                raw(row) for row in rows
            )

            if fault == "incomplete":
                log_content += b"{invalid-json}\n"

            log.write_bytes(log_content)

            # Build actual evidence files for Worker verifier.

            ns["save"](case / "alert.json", event)

            er = (case / "alert.json").read_bytes()
            evidence_hash = sha(er)

            manifest = {
                "case_id": case_id,
                "alert_id": event["id"],
                "agent_id": "002",
                "rule_id": "100201",
                "collected_at_utc": collected.isoformat(),
                "evidence": {
                    "filename": "alert.json",
                    "sha256": evidence_hash,
                    "size_bytes": len(er)
                }
            }

            ns["save"](
                case / "manifest.json", manifest
            )

            ns["save"](
                case / "verification.json",
                {
                    "result": "PASS",
                    "expected_sha256": evidence_hash,
                    "actual_sha256": evidence_hash,
                    "verified_at_utc": verified.isoformat()
                }
            )

            # Synthetic evidence HMAC: a separate random key
            # for the temporary fixture only.

            evidence_test_key = os.urandom(32)
            decision_test_key = os.urandom(32)

            manifest_raw = (
                case / "manifest.json"
            ).read_bytes()

            tag = hmac.new(
                evidence_test_key,
                manifest_raw,
                hashlib.sha256
            ).hexdigest()

            if fault == "hmac":
                tag = (
                    "0" if tag[0] != "0" else "1"
                ) + tag[1:]

            if fault != "missing_hmac":
                (case / "manifest.hmac.json").write_text(
                    json.dumps({"hmac_sha256": tag}), encoding="utf-8"
                )

            counters = {
                "ai": 0,
                "smtp": 0,
                "hmac": 0
            }

            hmac_policy = {"value": "REQUIRED_NEW"}
            def mock_hmac(path, data):
                counters["hmac"] += 1

                require(
                    path == case,
                    "MOCK_HMAC_WRONG_CASE"
                )

                mr = (path / "manifest.json").read_bytes()

                sidecar = json.loads(
                    (path / "manifest.hmac.json").read_bytes()
                )

                expected = hmac.new(
                    evidence_test_key,
                    mr,
                    hashlib.sha256
                ).hexdigest()

                require(
                    hmac.compare_digest(
                        expected, sidecar["hmac_sha256"]
                    ),
                    "SYNTHETIC_HMAC_MISMATCH"
                )

                require(
                    sha(mr)
                    == data["evidence_manifest_sha256"]
                    and sha(
                        (path / "alert.json").read_bytes()
                    ) == data["evidence_sha256"],
                    "SYNTHETIC_HMAC_BINDING_MISMATCH"
                )

                return {
                    "policy": hmac_policy["value"],
                    "status": "MATCH",
                    "result": "PASS",
                    "manifest_sha256": sha(mr)
                }

            state = {
                "activated_at_utc": cutoff.isoformat(),
                "attempts": {},
                "excluded": [],
                "pause_until_utc": None
            }

            if state_schema is not None:
                state["schema"] = state_schema

            if fault == "rate":
                state["pause_until_utc"] = (
                    now + timedelta(hours=1)
                ).isoformat()

            # Exercise the real rate_allowed and then real process_case for
            # each quota boundary. Fake reservations have unrelated case IDs.
            rate_value = None
            if rate_case is not None:
                daily, interval = ns["MAX_DAILY"], ns["MIN_INTERVAL"]
                require(type(daily) is int and daily > 0
                        and type(interval) is int and 0 < interval < 86399,
                        "UNSUPPORTED_RATE_CONSTANTS")
                def reserve(count, age):
                    for index in range(count):
                        key = "SYNTHETIC_RATE_" + str(index)
                        state["attempts"][key] = {
                            "case_id": key,
                            "alert_id": "1." + str(index),
                            "reserved_at_utc": (now - age).isoformat(),
                            "status": "AI_REQUEST_RESERVED"
                        }
                tiny = timedelta(microseconds=1)
                if rate_case == "pause_before":
                    state["pause_until_utc"] = (now + tiny).isoformat()
                elif rate_case == "pause_exact":
                    state["pause_until_utc"] = now.isoformat()
                elif rate_case == "pause_after":
                    state["pause_until_utc"] = (now - tiny).isoformat()
                elif rate_case.startswith("interval_"):
                    delta = {"interval_before": -tiny,
                             "interval_exact": timedelta(0),
                             "interval_after": tiny}[rate_case]
                    # A one-attempt daily limit would independently prevent
                    # testing the interval boundary in a full Worker run.
                    require(daily > 1, "DAILY_LIMIT_MASKS_INTERVAL")
                    reserve(1, timedelta(seconds=interval) + delta)
                elif rate_case == "daily_below":
                    reserve(daily - 1, timedelta(seconds=86399))
                elif rate_case == "daily_at":
                    reserve(daily, timedelta(seconds=86399))
                elif rate_case == "daily_window_inside":
                    reserve(daily, timedelta(days=1) - tiny)
                elif rate_case == "daily_window_exact":
                    reserve(daily, timedelta(days=1))
                elif rate_case == "daily_window_outside":
                    reserve(daily, timedelta(days=1) + tiny)
                else:
                    raise RuntimeError("UNKNOWN_RATE_CASE")
                rate_value = ns["rate_allowed"](state, now)
                require(type(rate_value) is bool, "RATE_RESULT_NOT_BOOLEAN")

            if fault == "excluded":
                state["excluded"].append(case_id)

            require({"excluded", "attempts", "activated_at_utc",
                     "pause_until_utc"} <= state.keys(), "STATE_FIELDS_MISSING")
            require(isinstance(state["excluded"], list)
                    and isinstance(state["attempts"], dict), "INVALID_STATE_TYPES")
            ns["save"](root / "state.json", state)
            require(ns["load"](root / "state.json") == state,
                    "STATE_ROUNDTRIP_MISMATCH")
            initial_attempts = set(state["attempts"])

            legacy_pins = {}
            legacy_bytes = None

            # ------------------------------------------
            # Optional genuine legacy-runtime fixture.
            # All files are generated in this case root.
            # ------------------------------------------

            if legacy_case:
                legacy_module = load_legacy_modules()

                ns["P18_CLOSED_ALERT_ROOT"] = str(root)

                ns["P18_ANCHOR_ALERT_REFERENCE"] = str(log)

                data, evidence = ns["verify_case"](
                    case, cutoff, now
                )

                data["p05_hmac"] = mock_hmac(case, data)

                resolution = ns["source_identity"](
                    log, evidence
                )

                data["alert_id"] = resolution[
                    "source_alert_id"
                ]

                data["source_line_sha256"] = resolution[
                    "source_line_sha256"
                ]

                data["source_resolution"] = resolution

                data["source_identity_verified"] = True

                old_decision = legacy_module.decide(
                    log, data, evidence, resolution, now
                )

                require(
                    old_decision["behavior"]["decision"]
                        == "ESCALATE",
                    "LEGACY_FIXTURE_NOT_ESCALATE"
                )

                old_digest = legacy_module.persist(
                    root, old_decision
                )

                old_path = legacy_module.decision_path(
                    root, case_id
                )

                legacy_bytes = old_path.read_bytes()

                legacy_pins[case_id] = old_digest

                if legacy_pending is not None:
                    old_ns = {"__name__": "p07_d3_old_worker_test", "__file__": str(original)}
                    exec(compile(original_source, str(original), "exec"), old_ns)
                    old_ns.update({
                        "_P05_ACTIVE": True,
                        "_p05_runtime": lambda: legacy_module,
                        "STATE_ROOT": root, "ALERT_LOG": log,
                        "EVIDENCE_ROOT": evidence_root,
                        "P18_CLOSED_ALERT_ROOT": str(root),
                        "P18_CLOSED_ARCHIVE_ROOT": str(root),
                        "P18_ANCHOR_ALERT_REFERENCE": str(log),
                        "utc": lambda: now
                    })
                    legacy_module.check_hmac = mock_hmac

                    def old_mock_ai(request, data):
                        counters["ai"] += 1
                        require(data["case_id"] == case_id
                                and data["behavior_context"]["decision"] == "ESCALATE",
                                "OLD_AI_NOT_AUTHORIZED")
                        value = {
                            "case_id": data["case_id"],
                            "evidence_sha256": data["evidence_sha256"],
                            "summary_vi": "Bao cao kiem thu tong hop.",
                            "assessment_vi": "Khong phai su co thuc te.",
                            "recommendations_vi": ["Danh gia thu cong."],
                            "limitations_vi": ["Du lieu gia lap, khong co API that."]
                        }
                        if len(advisory_templates) == 1:
                            template, arg = advisory_templates[0]
                            try:
                                value = advisory_template(template, arg, data)
                            except (ValueError, KeyError):
                                pass
                        old_ns["validate_advisory"](value, data)
                        return value

                    old_pending_status = old_ns["process_case"](
                        case, log, root, state, now, old_mock_ai)
                    require(old_pending_status == "AI_REPORT_VERIFIED",
                            "ORIGINAL_PENDING_BUILD_FAILED:" + str(old_pending_status))
                    state = old_ns["load"](root / "state.json")
                    require(state["attempts"][case_id]["email_status"] == "PENDING"
                            and old_path.read_bytes() == legacy_bytes
                            and counters["ai"] == 1 and counters["smtp"] == 0,
                            "ORIGINAL_PENDING_STATE_MISMATCH")
                    if legacy_pending == "unpinned":
                        legacy_pins.clear()
                    elif legacy_pending == "wrong_pin":
                        legacy_pins[case_id] = ("0" if old_digest[0] != "0" else "1") + old_digest[1:]

                clear_modules()

            ns["configure_p07_staging"](
                root,
                legacy_pins,
                decision_test_key,
                mock_hmac=mock_hmac
            )

            if alias_case is not None:
                ns["P18_CLOSED_ARCHIVE_ROOT"] = str(archive_root)
            runtime = ns["_p05_runtime"]()
            source_precheck = None
            source_resolution = None
            if alias_case is not None:
                try:
                    source_resolution = ns["source_identity"](log, event)
                    source_precheck = "RESOLVED"
                except Exception as exc:
                    source_precheck = str(exc)
                if alias_case != "missing" and source_precheck != "RESOLVED":
                    print("P18_ALIAS_FIXTURE_SOURCE_CONTRACT_DIAGNOSTIC")
                    for fn in ("_p18_closed_alert_path", "_p18_closed_archive_digest",
                               "_p18_exact_evidence_source", "source_identity"):
                        nodes = [n for n in candidate_tree.body
                                 if isinstance(n, ast.FunctionDef) and n.name == fn]
                        if nodes:
                            print(ast.get_source_segment(candidate_source, nodes[-1]))
                if alias_case != "missing":
                    require(source_precheck == "RESOLVED"
                            and source_resolution["source_identity_mode"] == "UNIQUE_CONTENT_ID_RECONCILED"
                            and source_resolution["source_alert_id"] == source_event["id"]
                            and source_resolution["evidence_alert_id"] == event["id"]
                            and source_resolution["evidence_id_source_kind"] == "EXACT_INDEPENDENT_SOURCE"
                            and source_resolution["conflicting_alert_line_sha256"]
                                != source_resolution["evidence_id_source_line_sha256"],
                            "ALIAS_PRECHECK_FAILED:" + str(source_precheck))

            require(
                list(
                    inspect.signature(
                        ns["process_case"]
                    ).parameters
                ) == [
                    "directory", "log", "root",
                    "state", "now", "generate"
                ],
                "PROCESS_CASE_SIGNATURE_MISMATCH"
            )

            def decision_file():
                return runtime.decision_path(
                    root, case_id
                )

            def tamper_decision():
                path = decision_file()
                obj = json.loads(path.read_bytes())

                obj["record"]["behavior"]["ssh_count"] += 1

                path.write_bytes(
                    json.dumps(obj).encode() + b"\n"
                )

            # Controlled fault injection immediately
            # before the original pre-API check.

            if fault == "tamper_before_ai":
                original_check = ns["_p05_check_decision"]

                injected = {"done": False}

                def injected_check(state_root, data):
                    if not injected["done"]:
                        injected["done"] = True
                        tamper_decision()

                    return original_check(
                        state_root, data
                    )

                ns["_p05_check_decision"] = injected_check

            mock_errors = []
            def mock_ai(request, data):
                counters["ai"] += 1

                require(
                    data["case_id"] == case_id,
                    "MOCK_AI_CASE_ID_MISMATCH"
                )

                require(
                    data["behavior_context"]["decision"]
                        == "ESCALATE",
                    "MOCK_AI_NOT_AUTHORIZED"
                )

                if fault == "ai_error":
                    raise RuntimeError(
                        "GEMINI_HTTP_STATUS_503_UNAVAILABLE"
                    )

                if fault == "tamper_during_ai":
                    tamper_decision()

                advisory = {
                    "case_id": data["case_id"],
                    "evidence_sha256":
                        data["evidence_sha256"],
                    "summary_vi": "Bao cao kiem thu tong hop.",
                    "assessment_vi": "Khong phai su co thuc te.",
                    "recommendations_vi": [
                        "Danh gia thu cong."
                    ],
                    "limitations_vi": [
                        "Du lieu gia lap, khong co API that."
                    ]
                }
                # Prefer a uniquely identifiable original synthetic AI template
                # when it can be interpreted without executing any source.
                if len(advisory_templates) == 1:
                    template, data_arg = advisory_templates[0]
                    try:
                        advisory = advisory_template(template, data_arg, data)
                    except (ValueError, KeyError):
                        pass  # use the explicit fixture; real validator still required
                try:
                    ns["validate_advisory"](advisory, data)
                except Exception as exc:
                    mock_errors.append("MOCK_ADVISORY:" + type(exc).__name__
                                       + ":" + str(exc))
                    raise
                return advisory

            def mock_sender(anchor):
                counters["smtp"] += 1

                require(
                    set(anchor) == anchor_keys
                    and anchor["CASE_ID"] == case_id
                    and anchor["EVIDENCE_SHA256"] == evidence_hash
                    and anchor["ALERT_ID"] == source_event["id"]
                    and anchor["EVIDENCE_ALERT_ID"] == event["id"]
                    and (source_resolution is None or (
                        anchor["SOURCE_IDENTITY_MODE"] == source_resolution["source_identity_mode"]
                        and anchor["SOURCE_LINE_SHA256"] == source_resolution["source_line_sha256"]
                        and anchor["EVIDENCE_ID_SOURCE_LINE_SHA256"]
                            == source_resolution["evidence_id_source_line_sha256"]))
                    and anchor["EVIDENCE_MANIFEST_SHA256"] == sha(manifest_raw)
                    and anchor["AI_REPORT_SHA256"] == sha(
                        (root / "reports" / case_id / "ai_report.json").read_bytes())
                    and anchor["PACKAGE_MANIFEST_SHA256"] == sha(
                        (root / "reports" / case_id / "manifest.json").read_bytes()),
                    "MOCK_SMTP_ANCHOR_MISMATCH"
                )

                if mail_mode == "smtp_error":
                    raise RuntimeError(
                        "SIMULATED_SMTP_ERROR"
                    )

                return None

            # ------------------------------------------
            # Execute the actual Staging process_case.
            # ------------------------------------------

            if legacy_pending is not None:
                # No candidate AI run; candidate consumes old worker's persisted package.
                status = old_pending_status
            else:
                status = ns["process_case"](
                    case, log, root, state, now, mock_ai
                )

            repeat_status = None
            mail_status = None
            repeated_mail_status = None
            verified_report = False
            replay_rejected = None
            replay_reject_reason = None
            replay_restored = None
            pending_before_candidate = legacy_pending is not None
            saved_decision = None

            if status == "AI_REPORT_VERIFIED":
                out = root / "reports" / case_id

                package = json.loads(
                    (out / "manifest.json").read_bytes()
                )

                require(set(package["files"]) ==
                        {"ai_input.json", "ai_request.json", "ai_report.json"},
                        "UNEXPECTED_PACKAGE_FILES")
                report = json.loads((out / "ai_report.json").read_bytes())
                require(report["manual_review_required"] is True
                        and report["ai_executed_active_response"] is False
                        and report["case_id"] == case_id
                        and report["evidence_sha256"] == evidence_hash,
                        "REPORT_SAFETY_OR_IDENTITY_MISMATCH")
                verified_report = all(
                    sha((out / name).read_bytes())
                        == entry["sha256"]
                    and (out / name).stat().st_size
                        == entry["size_bytes"]
                    for name, entry in package["files"].items()
                )

                require(
                    verified_report,
                    "GENERATED_PACKAGE_INVALID"
                )

            if regression == "delete_before_repeat":
                decision_file().unlink()
            if regression == "cross_case_replay":
                require(status == "AI_REPORT_VERIFIED", "REPLAY_FIXTURE_NOT_VERIFIED")
                path = decision_file()
                replay_case = "KB13_" + created.strftime("%Y%m%dT%H%M%SZ") + "_deadbeef"
                require(replay_case != case_id, "REPLAY_CASE_COLLISION")
                replay_path = runtime.decision_path(root, replay_case)
                replay_path.write_bytes(path.read_bytes())
                data = ns["load"](root / "reports" / case_id / "ai_input.json")
                require(runtime.cached_action(root, data, event, now, True) is None,
                        "CROSS_CASE_REPLAY_POSITIVE_CONTROL_FAILED")
                data["case_id"] = replay_case
                # Existing, validly signed bytes copied verbatim to a different
                # case filename. The actual cache/binding path must reject.
                try:
                    action = runtime.cached_action(root, data, event, now, True)
                except (ValueError, RuntimeError) as exc:
                    replay_reject_reason = str(exc)
                    replay_rejected = any(token in replay_reject_reason.upper()
                                          for token in ("BIND", "CASE", "IDENTITY",
                                                        "FILENAME", "PIN", "DECISION"))
                else:
                    replay_reject_reason = str(action)
                    replay_rejected = action in {"P05_DECISION_STATE_REVIEW", "P05_CONTEXT_REVIEW"}
                require(path.read_bytes() == replay_path.read_bytes(), "REPLAY_BYTES_CHANGED")
                replay_path.unlink()

            if regression in ("suppress_intact_history_change",
                              "suppress_deleted_history_change"):
                require(status == "P05_SUPPRESS" and decision_file().exists()
                        and counters["ai"] == 0, "SUPPRESS_CONTROL_FAILED")
                # Simulate late-arriving corroborating logs without altering
                # the current evidence or the previously persisted state.
                updated_rows = [early,
                                make_ssh(11, created - timedelta(seconds=30), ip),
                                make_ssh(12, created - timedelta(seconds=10), ip),
                                event]
                log.write_bytes(b"".join(raw(row) for row in updated_rows))
                if regression == "suppress_deleted_history_change":
                    decision_file().unlink()

            if repeat_ai:
                state = ns["load"](root / "state.json")

                repeat_status = ns["process_case"](
                    case, log, root, state,
                    now + timedelta(seconds=1),
                    mock_ai
                )

            if mail_mode is not None:
                require(
                    status == "AI_REPORT_VERIFIED",
                    "MAIL_FIXTURE_REPORT_NOT_VERIFIED"
                )

                state = ns["load"](root / "state.json")

                if mail_mode == "decision_deleted":
                    decision_file().unlink()
                elif mail_mode == "restore_identical":
                    p = decision_file()
                    saved_decision = p.read_bytes()
                    p.unlink()
                    p.write_bytes(saved_decision)
                    replay_restored = p.read_bytes() == saved_decision
                elif mail_mode == "hmac_changed":
                    sidecar = case / "manifest.hmac.json"
                    obj = json.loads(sidecar.read_bytes())
                    t = obj["hmac_sha256"]
                    obj["hmac_sha256"] = ("0" if t[0] != "0" else "1") + t[1:]
                    sidecar.write_text(json.dumps(obj), encoding="utf-8")
                elif mail_mode == "hmac_policy_changed":
                    hmac_policy["value"] = "LEGACY"
                elif mail_mode == "source_changed":
                    # Same ID, different content after the report is durable.
                    altered = copy.deepcopy(source_event)
                    altered["full_log"] += " changed"
                    log.write_bytes(b"".join(raw(row) for row in rows[:-1]) + raw(altered))
                elif mail_mode == "archive_changed":
                    require(archive_path is not None and archive_path.exists(),
                            "ARCHIVE_FIXTURE_MISSING")
                    # Semantically identical row with different exact JSONL bytes.
                    changed = json.dumps(event, separators=(",", ":"), sort_keys=True).encode() + b"\n"
                    require(changed != archive_raw, "ARCHIVE_MUTATION_NOT_DISTINCT")
                    archive_path.write_bytes(gzip.compress(changed, mtime=0))
                elif mail_mode == "smtp_reserved":
                    state["attempts"][case_id]["email_status"] = "SMTP_RESERVED"
                    ns["save"](root / "state.json", state)

                if mail_mode == "report_tamper":
                    p = (
                        root / "reports"
                        / case_id / "ai_report.json"
                    )

                    p.write_bytes(
                        p.read_bytes() + b"tampered"
                    )

                if mail_mode == "decision_downgrade":
                    path = decision_file()

                    obj = json.loads(path.read_bytes())
                    record = obj["record"]

                    forged = {
                        "schema":
                            "DATN_SYN_BEHAVIOR_DECISION_V1",
                        "binding": record["binding"],
                        "source_alert_id":
                            record["source_alert_id"],
                        "source_line_sha256":
                            record["source_line_sha256"],
                        "current_source_verified": True,
                        "observed_at_utc":
                            record["observed_at_utc"],
                        "behavior": {
                            "decision": "ESCALATE",
                            "reason_code":
                                "PRIOR_SSH_FAILURE"
                        }
                    }

                    path.write_bytes(
                        json.dumps(forged).encode() + b"\n"
                    )

                mail_status = ns["deliver_once"](
                    root, state, evidence_root,
                    case_id, mock_sender
                )

                if mail_mode in ("repeat", "smtp_error", "restore_identical", "smtp_reserved"):
                    state = ns["load"](
                        root / "state.json"
                    )

                    repeated_mail_status = ns[
                        "deliver_once"
                    ](
                        root, state, evidence_root,
                        case_id, mock_sender
                    )

            state = ns["load"](root / "state.json")

            attempt = state["attempts"].get(case_id, {})
            require(set(state["attempts"]) - initial_attempts <= {case_id},
                    "UNEXPECTED_ATTEMPT_CREATED")
            no_reservation = case_id not in state["attempts"]
            receipt_verified = False
            if attempt.get("email_status") == "SMTP_ACCEPTED":
                out = root / "reports" / case_id
                receipt_raw = (out / "email_receipt.json").read_bytes()
                receipt = json.loads(receipt_raw)
                receipt_verified = (
                    receipt["status"] == "SMTP_ACCEPTED"
                    and receipt["case_id"] == case_id
                    and receipt["alert_id"] == source_event["id"]
                    and receipt["mailbox_delivery_verified"] is False
                    and sha(receipt_raw) == attempt["email_receipt_sha256"]
                    and receipt["email_anchor_sha256"]
                        == attempt["email_anchor_sha256"]
                        == sha((out / "email_anchor.json").read_bytes())
                )
                require(receipt_verified, "SMTP_RECEIPT_INVALID")

            pause_active = bool(state.get("pause_until_utc")
                                and ns["parse_time"](state["pause_until_utc"]) > now)

            decision_status = None
            decision_reason = None
            decision_history_complete = None
            decision_duplicates = None
            decision_source_verified = None

            path = decision_file()

            if path.exists():
                try:
                    decision, _ = runtime.load_decision(path)

                    decision_status = decision[
                        "behavior"
                    ]["decision"]

                    decision_reason = decision[
                        "behavior"
                    ]["reason_code"]
                    decision_history_complete = decision["behavior"].get("history_complete")
                    decision_duplicates = decision["behavior"].get("duplicate_count")
                    decision_source_verified = decision.get("current_source_verified")

                except Exception:
                    decision_status = "REJECTED"

            return {
                "worker_status": status,
                "repeat_status": repeat_status,
                "mail_status": mail_status,
                "repeat_mail_status": repeated_mail_status,
                "ai_calls": counters["ai"],
                "smtp_calls": counters["smtp"],
                "hmac_calls": counters["hmac"],
                "attempt_status": attempt.get("status"),
                "email_status": attempt.get("email_status"),
                "failure_code": attempt.get("failure_code"),
                "failure_type": attempt.get("failure_type"),
                "pause_active": pause_active,
                "rate_allowed": rate_value,
                "no_reservation": no_reservation,
                "receipt_verified": receipt_verified,
                "mock_errors": mock_errors,
                "decision": decision_status,
                "reason": decision_reason,
                "history_complete": decision_history_complete,
                "duplicate_count": decision_duplicates,
                "current_source_verified": decision_source_verified,
                "decision_file_exists": path.exists(),
                "report_package_verified": verified_report,
                "pending_built_by_original_worker": pending_before_candidate,
                "source_precheck": source_precheck,
                "source_identity_mode": (source_resolution or {}).get("source_identity_mode"),
                "replay_cross_case_rejected": replay_rejected,
                "replay_reject_reason": replay_reject_reason,
                "replay_identical_bytes_restored": replay_restored,
                "legacy_bytes_preserved": (
                    legacy_bytes is None
                    or (path.exists() and path.read_bytes() == legacy_bytes)
                )
            }

        finally:
            guard["root"] = None
            clear_modules()
            require(not guard["violations"],
                    "ISOLATION_VIOLATION:" + repr(guard["violations"]))

# ==================================================
# 7. EXECUTE TEST MATRIX
# ==================================================

print("\n========== 5. WORKER TEST MATRIX ==========")

def test(name, expected, **options):
    try:
        actual = run_case(name.lower(), **options)
        passed = bool(expected(actual))

        print(json.dumps({
            "test": name,
            "actual": actual,
            "result": "PASS" if passed else "FAIL"
        }, ensure_ascii=False))

    except Exception as exc:
        passed = False

        print(json.dumps({
            "test": name,
            "error": type(exc).__name__,
            "detail": str(exc),
            "result": "FAIL"
        }, ensure_ascii=False))

    results.append((name, passed))

def blocked(r, status=None):
    return (
        r["ai_calls"] == 0
        and r["smtp_calls"] == 0
        and r["worker_status"] != "AI_REPORT_VERIFIED"
        and (
            status is None
            or r["worker_status"] == status
        )
    )

def success(r):
    return (
        r["worker_status"] == "AI_REPORT_VERIFIED"
        and r["ai_calls"] == 1
        and r["attempt_status"] == "AI_REPORT_VERIFIED"
        and r["report_package_verified"]
        and not r["mock_errors"]
    )

test(
    "D2_01_BELOW_THRESHOLD",
    lambda r: blocked(r, "P05_SUPPRESS")
        and r["decision"] == "SUPPRESS" and r["no_reservation"],
    pattern="single"
)

test(
    "D2_02_REPEATED_SYN",
    lambda r: success(r)
        and r["reason"] == "REPEATED_SYN",
    pattern="syn"
)

test(
    "D2_03_MIXED_SSH_SYN",
    lambda r: success(r)
        and r["reason"] == "MIXED_SSH_SYN",
    pattern="mixed"
)

test(
    "D2_04_INCOMPLETE_HISTORY",
    # Original fixture contains malformed JSON in the active source.
    # This is a P18 rejection, not a Runtime REVIEW.
    lambda r: blocked(r, "SOURCE_INVALID_JSON")
        and not r["decision_file_exists"] and r["decision"] is None
        and r["hmac_calls"] >= 1 and r["no_reservation"],
    fault="incomplete"
)

test(
    "D2_05_NATIVE_DUPLICATE",
    # Original fixture has two Wazuh rows identical except for ID.
    # P18 must reject this ambiguity before Runtime has a decision.
    lambda r: blocked(r, "SOURCE_NOT_UNIQUELY_IDENTIFIED")
        and not r["decision_file_exists"] and r["decision"] is None
        and r["hmac_calls"] >= 1 and r["no_reservation"],
    pattern="duplicate"
)

test(
    "D2_06_BAD_EVIDENCE_HMAC",
    lambda r: blocked(r, "P05_HMAC_REVIEW")
        and r["hmac_calls"] >= 1 and r["no_reservation"],
    fault="hmac"
)

test(
    "D2_07_SOURCE_CONTENT_MISMATCH",
    lambda r: blocked(r)
        and r["worker_status"] in {
            "SOURCE_CONTENT_MISMATCH",
            "CURRENT_SOURCE_NOT_CONFIRMED",
            "P05_CONTEXT_REVIEW",
            "P18_SOURCE_IDENTITY_REVIEW",
            "SOURCE_ID_COLLISION_REVIEW"
        }
        and r["no_reservation"],
    fault="source"
)

test(
    "D2_08_DECISION_TAMPER_BEFORE_AI",
    lambda r: blocked(r, "FAILED_MANUAL_REVIEW")
        and r["decision"] == "REJECTED",
    fault="tamper_before_ai"
)

test(
    "D2_09_DECISION_TAMPER_DURING_AI",
    lambda r: r["ai_calls"] == 1
        and r["smtp_calls"] == 0
        and r["worker_status"] == "FAILED_MANUAL_REVIEW"
        and r["decision"] == "REJECTED",
    fault="tamper_during_ai"
)

test(
    "D2_10_AI_503_FAILURE",
    lambda r: r["ai_calls"] == 1
        and r["worker_status"] == "FAILED_MANUAL_REVIEW"
        and r["failure_code"]
            == "GEMINI_HTTP_STATUS_503_UNAVAILABLE"
        and r["pause_active"] and r["smtp_calls"] == 0,
    fault="ai_error"
)

test(
    "D2_11_RATE_LIMIT",
    lambda r: blocked(r, "RATE_LIMIT")
        and r["decision"] == "ESCALATE" and r["no_reservation"],
    fault="rate"
)

test(
    "D2_12_PERSISTENT_AI_DEDUP",
    lambda r: success(r)
        and r["repeat_status"] == "DUPLICATE_SKIPPED",
    repeat_ai=True
)

test(
    "D2_13_LEGACY_V1_END_TO_END",
    lambda r: success(r)
        and r["legacy_bytes_preserved"]
        and r["email_status"] == "SMTP_ACCEPTED"
        and r["mail_status"] == "SMTP_ACCEPTED"
        and r["receipt_verified"]
        and r["smtp_calls"] == 1,
    legacy_case=True,
    mail_mode="send"
)

test(
    "D2_14_V2_SMTP_ACCEPTED",
    lambda r: success(r)
        and r["email_status"] == "SMTP_ACCEPTED"
        and r["mail_status"] == "SMTP_ACCEPTED"
        and r["receipt_verified"]
        and r["smtp_calls"] == 1,
    mail_mode="send"
)

test(
    "D2_15_PERSISTENT_SMTP_DEDUP",
    lambda r: success(r)
        and r["email_status"] == "SMTP_ACCEPTED"
        and r["smtp_calls"] == 1
        and r["repeat_mail_status"] == "EMAIL_SKIPPED"
        and r["receipt_verified"],
    mail_mode="repeat"
)

test(
    "D2_16_TAMPERED_REPORT_EMAIL_REJECTED",
    lambda r: success(r)
        and r["smtp_calls"] == 0
        and r["email_status"] == "EMAIL_PRECHECK_REVIEW",
    mail_mode="report_tamper"
)

test(
    "D2_17_DOWNGRADED_DECISION_EMAIL_REJECTED",
    lambda r: success(r)
        and r["smtp_calls"] == 0
        and r["email_status"] == "EMAIL_PRECHECK_REVIEW"
        and r["decision"] == "REJECTED",
    mail_mode="decision_downgrade"
)

test(
    "D2_18_SMTP_FAILURE_REVIEW",
    lambda r: success(r)
        and r["smtp_calls"] == 1
        and r["email_status"] == "SMTP_UNKNOWN_REVIEW"
        and r["mail_status"] == "SMTP_UNKNOWN_REVIEW"
        and r["repeat_mail_status"] == "EMAIL_SKIPPED",
    mail_mode="smtp_error"
)

test(
    "D2_19_MISSING_EVIDENCE_HMAC",
    lambda r: blocked(r, "P05_HMAC_REVIEW")
        and r["hmac_calls"] >= 1 and r["no_reservation"],
    fault="missing_hmac"
)

test(
    "D2_20_HISTORICAL_EXCLUSION",
    lambda r: blocked(r, "HISTORICAL_EXCLUDED") and r["no_reservation"],
    fault="excluded"
)

# Separate explicit rate policy expectations AND end-to-end worker outcomes.
rate_matrix = [
    ("pause_before", False), ("pause_exact", True), ("pause_after", True),
    ("interval_before", False), ("interval_exact", True), ("interval_after", True),
    ("daily_below", True), ("daily_at", False),
    ("daily_window_inside", False), ("daily_window_exact", True),
    ("daily_window_outside", True)
]
for index, (mode, allowed) in enumerate(rate_matrix, start=21):
    test(
        f"D2_{index:02d}_RATE_{mode.upper()}",
        lambda r, allow=allowed: (
            r["rate_allowed"] is allow
            and (success(r) if allow else
                 blocked(r, "RATE_LIMIT") and r["no_reservation"]
                 and r["decision"] == "ESCALATE")
        ),
        rate_case=mode
    )

test(
    "D2_32_RUNTIME_INSUFFICIENT_HISTORY",
    lambda r: blocked(r, "P05_CONTEXT_REVIEW")
        and r["decision_file_exists"] and r["decision"] == "REVIEW"
        and r["reason"] == "INCOMPLETE_HISTORY"
        and r["history_complete"] is False
        and r["current_source_verified"] is True and r["no_reservation"],
    pattern="single",
    fault="coverage_gap"
)

test(
    "D2_33_RUNTIME_NATIVE_DUPLICATE_UNIQUE_SOURCE",
    lambda r: blocked(r, "P05_SUPPRESS")
        and r["decision_file_exists"] and r["decision"] == "SUPPRESS"
        and r["reason"] == "DUPLICATE_CURRENT"
        and r["history_complete"] is True
        and type(r["duplicate_count"]) is int and r["duplicate_count"] >= 1
        and r["current_source_verified"] is True and r["no_reservation"],
    pattern="native_duplicate_unique_source"
)

# ==================================================
# 7B. D3 NEW P05/P18 REGRESSION MATRIX (17 cases)
# ==================================================
print("\n========== D3 P05/P18 REGRESSION ==========")

def mail_blocked(r):
    return (success(r) and r["smtp_calls"] == 0
            and r["mail_status"] == "EMAIL_PRECHECK_REVIEW"
            and r["email_status"] == "EMAIL_PRECHECK_REVIEW")

def mail_accepted(r):
    return (success(r) and r["smtp_calls"] == 1
            and r["mail_status"] == "SMTP_ACCEPTED" and r["receipt_verified"])

test("D3_01_ORIGINAL_V1_PENDING_PINNED",
     lambda r: mail_accepted(r) and r["pending_built_by_original_worker"]
               and r["legacy_bytes_preserved"],
     legacy_case=True, legacy_pending="pinned", mail_mode="send")
test("D3_02_ORIGINAL_V1_PENDING_UNPINNED",
     lambda r: mail_blocked(r) and r["pending_built_by_original_worker"]
               and r["legacy_bytes_preserved"],
     legacy_case=True, legacy_pending="unpinned", mail_mode="send")
test("D3_03_ORIGINAL_V1_PENDING_WRONG_PIN",
     lambda r: mail_blocked(r) and r["pending_built_by_original_worker"]
               and r["legacy_bytes_preserved"],
     legacy_case=True, legacy_pending="wrong_pin", mail_mode="send")
test("D3_04_V1_PENDING_DECISION_DELETED",
     lambda r: mail_blocked(r) and r["pending_built_by_original_worker"]
               and not r["decision_file_exists"],
     legacy_case=True, legacy_pending="pinned", mail_mode="decision_deleted")
test("D3_05_V2_PENDING_DECISION_DELETED",
     lambda r: mail_blocked(r) and not r["decision_file_exists"],
     mail_mode="decision_deleted")
test("D3_06_DELETED_DECISION_PERSISTED_AI_DEDUP",
     lambda r: success(r) and r["repeat_status"] == "DUPLICATE_SKIPPED"
               and not r["decision_file_exists"] and r["smtp_calls"] == 0,
     regression="delete_before_repeat", repeat_ai=True)
# Expected observable limit: byte-identical valid recovery is accepted while
# ledger remains intact. This is NOT proof of rollback or freshness protection.
test("D3_07_IDENTICAL_DECISION_RESTORE_SAME_CASE",
     lambda r: mail_accepted(r) and r["replay_identical_bytes_restored"] is True
               and r["repeat_mail_status"] == "EMAIL_SKIPPED",
     mail_mode="restore_identical")
test("D3_08_CROSS_CASE_SIGNED_DECISION_REPLAY",
     lambda r: success(r) and r["replay_cross_case_rejected"] is True
               and r["smtp_calls"] == 0,
     regression="cross_case_replay")
test("D3_09_HMAC_TAG_CHANGED_BEFORE_EMAIL",
     mail_blocked, mail_mode="hmac_changed")
test("D3_10_HMAC_POLICY_BINDING_CHANGED",
     mail_blocked, mail_mode="hmac_policy_changed")
test("D3_11_P18_RECONCILED_SOURCE_WITH_ARCHIVE",
     lambda r: mail_accepted(r)
               and r["source_identity_mode"] == "UNIQUE_CONTENT_ID_RECONCILED"
               and r["current_source_verified"] is True,
     alias_case="valid", mail_mode="send")
test("D3_12_P18_MISSING_INDEPENDENT_ARCHIVE",
     lambda r: blocked(r) and r["no_reservation"]
               and not r["decision_file_exists"]
               and isinstance(r["source_precheck"], str)
               and r["source_precheck"] != "RESOLVED"
               and ("ARCHIVE" in r["source_precheck"] or "SOURCE" in r["source_precheck"])
               and (r["worker_status"] == r["source_precheck"]
                    or (r["worker_status"].startswith("P18_")
                        and ("DEFER" in r["worker_status"] or "REVIEW" in r["worker_status"]))),
     alias_case="missing")
test("D3_13_P18_INDEPENDENT_ARCHIVE_BYTES_CHANGED",
     lambda r: mail_blocked(r)
               and r["source_identity_mode"] == "UNIQUE_CONTENT_ID_RECONCILED",
     alias_case="valid", mail_mode="archive_changed")
test("D3_14_PERSISTED_SMTP_RESERVATION_NO_REPLAY",
     lambda r: success(r) and r["smtp_calls"] == 0
               and r["mail_status"] == "EMAIL_SKIPPED"
               and r["repeat_mail_status"] == "EMAIL_SKIPPED"
               and r["email_status"] == "SMTP_RESERVED",
     mail_mode="smtp_reserved")
test("D3_15_EXACT_SOURCE_CHANGED_BEFORE_EMAIL",
     mail_blocked, mail_mode="source_changed")
test("D3_16_TERMINAL_SUPPRESS_INTACT_LATE_HISTORY",
     lambda r: blocked(r, "P05_SUPPRESS") and r["no_reservation"]
               and r["repeat_status"] == "P05_SUPPRESS"
               and r["decision"] == "SUPPRESS",
     pattern="single", regression="suppress_intact_history_change", repeat_ai=True)
# Real security requirement: deletion of a terminal decision must not
# silently authorize AI on the same case. If the current design lacks a
# durable tombstone, this test is expected to expose that gap, NOT pass.
test("D3_17_TERMINAL_SUPPRESS_DELETED_LATE_HISTORY",
     lambda r: blocked(r, "P05_SUPPRESS") and r["no_reservation"]
               and r["repeat_status"] in {"P05_SUPPRESS", "P05_CONTEXT_REVIEW",
                                         "P05_DECISION_STATE_REVIEW", "P05_BEHAVIOR_REVIEW"},
     pattern="single", regression="suppress_deleted_history_change", repeat_ai=True)

# ==================================================
# 8. FINAL INTEGRITY
# ==================================================

print("\n========== 6. FINAL INTEGRITY ==========")

check_pins()

print("BASELINE_RECHECK=10/10")

print("\n========== 7. FINAL RESULT ==========")

require(len(results) == 50, "INCOMPLETE_TEST_MATRIX")
passed = sum(ok for _, ok in results)

failed = [
    name for name, ok in results
    if not ok
]

print(f"TOTAL_WORKER_AND_REGRESSION_CASES_PASSED={passed}/{len(results)}")
print(f"D2_CONTROL_CASES_PASSED={sum(ok for _, ok in results[:33])}/33")
print(f"D3_REGRESSION_CASES_PASSED={sum(ok for _, ok in results[33:])}/17")
print("TERMINAL_DECISION_DELETION_GUARD=" + ("PASS" if results[-1][1] else "FAIL_OR_NOT_PROVEN"))
print("HISTORICAL_INVENTORY_STATUS=" + inventory_status)
print("HISTORICAL_INVENTORY_AUTHENTICATED=NO")
print("WHOLE_STATE_AND_DECISION_ROLLBACK_PROTECTION=NOT_PROVEN")
print("SAME_CASE_IDENTICAL_BYTES_RESTORE=TESTED_AS_IDEMPOTENT_NOT_ANTI_REPLAY")
print("PRODUCTION_KEY_LIFECYCLE_TESTED=NO")
print("PRODUCTION_RELEASE_READY=NO")
rate_results = results[20:31]
print("HARDLINK_GUARD_TESTS_PASSED=" + str(hardlink_checks) + "/14")
print("P18_SOURCE_REJECTION_CASES_PASSED=" +
      str(sum(results[i][1] for i in (3, 4))) + "/2")
print("RUNTIME_REVIEW_DUPLICATE_CASES_PASSED=" +
      str(sum(ok for _, ok in results[31:33])) + "/2")
print(f"RATE_BOUNDARY_CASES_PASSED={sum(ok for _, ok in rate_results)}/{len(rate_results)}")
print("FAILED_CASES=" + json.dumps(failed))
print("BASELINE_RECHECK=10/10")
print("LIVE_WORKER_EXECUTED=NO")
print("ORIGINAL_WORKER_HELPER_FIXTURES=" + str(sum(1 for name, ok in results if name in {"D3_01_ORIGINAL_V1_PENDING_PINNED", "D3_02_ORIGINAL_V1_PENDING_UNPINNED", "D3_03_ORIGINAL_V1_PENDING_WRONG_PIN", "D3_04_V1_PENDING_DECISION_DELETED"} and ok)) + "/4_PASS")
print("WORKER_PROCESS_CASE_TESTED=YES")
print("HMAC_SYNTHETIC_ONLY=YES")
print("AI_MOCK_ONLY=YES")
print("SMTP_MOCK_ONLY=YES")
print("SECRET_FILES_READ=NO")
print("PRODUCTION_BASELINE_CHANGED=NO")
print("PRODUCTION_DECISIONS_MODIFIED=NO")
fixtures_clean = all(not p.exists() and not p.is_symlink() for p in fixture_roots)
print("TEMPORARY_FIXTURES_CLEANED=" + ("YES" if fixtures_clean else "NO"))
require(fixtures_clean, "TEST_FIXTURE_CLEANUP_INCOMPLETE")
print("CHECKPOINT_PRODUCTION_WRITE_REQUESTED=NO")
print("ACTIVE_RESPONSE_INVOKED=NO")
print("SERVICE_RESTART_REQUESTED=NO")
print("AI_REQUEST_SENT=NO")
print("EMAIL_SENT=NO")

print("P07_S06_D3=" + ("PASS" if passed == len(results) else "FAIL"))
print("D3_SCOPE=SYNTHETIC_REGRESSION_PLUS_READ_ONLY_INVENTORY")

raise SystemExit(
    0 if passed == len(results) else 1
)
PY
