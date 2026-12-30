
import os
import stat
import gzip
import json
import hashlib
from pathlib import Path
from datetime import datetime, timedelta, timezone

from datn_syn_behavior_gate_v1 import (
    WINDOW_SECONDS, SYN_RULE, SSH_RULES,
    parse_time, rule_id, event
)

ACTIVE_LIMIT = 64 * 1024 * 1024
ARCHIVE_LIMIT = 256 * 1024 * 1024
LINE_LIMIT = 1024 * 1024
RECORD_LIMIT = 20000

MONTHS = (
    "Jan", "Feb", "Mar", "Apr",
    "May", "Jun", "Jul", "Aug",
    "Sep", "Oct", "Nov", "Dec"
)

def unique_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value

    return result

def reject_constant(value):
    raise ValueError("INVALID_JSON_CONSTANT")


def approved_active_alias(path, st):
    import pwd
    import grp

    if (
        path.name != "alerts.json"
        or path.resolve() != path
        or st.st_nlink != 2
        or not stat.S_ISREG(st.st_mode)
        or stat.S_IMODE(st.st_mode) != 0o640
        or st.st_uid != pwd.getpwnam("wazuh").pw_uid
        or st.st_gid != grp.getgrnam("wazuh").gr_gid
    ):
        return None

    today = datetime.now(timezone.utc).date()
    matches = []

    for day in (today, today - timedelta(days=1)):
        alias = (
            path.parent / str(day.year)
            / MONTHS[day.month - 1]
            / ("ossec-alerts-%02d.json" % day.day)
        )

        if not alias.exists() or alias.is_symlink():
            continue

        if alias.resolve() != alias:
            continue

        other = alias.lstat()

        if (
            stat.S_ISREG(other.st_mode)
            and other.st_nlink == 2
            and (other.st_dev, other.st_ino)
                == (st.st_dev, st.st_ino)
            and other.st_uid == st.st_uid
            and other.st_gid == st.st_gid
            and stat.S_IMODE(other.st_mode) == 0o640
        ):
            matches.append(alias)

    return matches[0] if len(matches) == 1 else None


def scan(path, start, end, current_id):
    path = Path(path)

    if path.resolve() != path:
        raise ValueError("UNSAFE_SOURCE_PATH")

    compressed = path.suffix == ".gz"

    fd = os.open(
        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    rows = []
    refs = []
    invalid = 0
    first = None
    last = None
    days = set()

    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())

        alias = None

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_mode & 0o002
        ):
            raise ValueError("UNSAFE_SOURCE_FILE")

        if before.st_nlink != 1:
            alias = approved_active_alias(path, before)

            if alias is None:
                raise ValueError("UNSAFE_SOURCE_FILE")

        snapshot = before.st_size
        offset = 0

        if compressed:
            stream = gzip.GzipFile(fileobj=f, mode="rb")
        else:
            stream = f

            if path.name == "alerts.json":
                offset = max(0, snapshot - ACTIVE_LIMIT)
            elif snapshot > ARCHIVE_LIMIT:
                raise ValueError("ARCHIVE_TOO_LARGE")

            if offset:
                f.seek(offset - 1)

                if f.read(1) != b"\n":
                    skipped = f.readline(LINE_LIMIT + 1)

                    if len(skipped) > LINE_LIMIT:
                        raise ValueError("LINE_TOO_LARGE")

        try:
            while True:
                position = stream.tell()

                if compressed:
                    limit = LINE_LIMIT + 1
                else:
                    remaining = snapshot - position

                    if remaining <= 0:
                        break

                    limit = min(LINE_LIMIT + 1, remaining)

                raw = stream.readline(limit)

                if not raw:
                    break

                if len(raw) > LINE_LIMIT:
                    raise ValueError("LINE_TOO_LARGE")

                if compressed and stream.tell() > ARCHIVE_LIMIT:
                    raise ValueError("ARCHIVE_READ_LIMIT")

                if not raw.endswith(b"\n"):
                    invalid += 1
                    break

                raw = raw.rstrip(b"\r\n")

                try:
                    row = json.loads(
                        raw,
                        object_pairs_hook=unique_keys,
                        parse_constant=reject_constant
                    )

                    when = parse_time(row["timestamp"])
                    rule = rule_id(row)

                except (ValueError, KeyError, TypeError, AttributeError):
                    invalid += 1
                    continue

                first = when if first is None else min(first, when)
                last = when if last is None else max(last, when)

                days.add(when.date())

                relevant = (
                    start <= when <= end
                    and rule in SSH_RULES | {SYN_RULE}
                )

                if not relevant and row.get("id") != current_id:
                    continue

                if len(rows) >= RECORD_LIMIT:
                    raise ValueError("RECORD_LIMIT_EXCEEDED")

                rows.append(row)

                refs.append({
                    "alert_id": row.get("id"),
                    "path": str(path),
                    "selector": (
                        "uncompressed_byte_offset:"
                        if compressed else "byte_offset:"
                    ) + str(position),
                    "line_sha256": hashlib.sha256(raw).hexdigest()
                })

        finally:
            if compressed:
                stream.close()

        after = os.fstat(f.fileno())
        current = path.lstat()

        if (
            not stat.S_ISREG(current.st_mode)
            or before.st_nlink != current.st_nlink
            or before.st_nlink != after.st_nlink
        ):
            raise ValueError("SOURCE_LINK_CHANGED")

        if alias is not None:
            if approved_active_alias(path, after) != alias:
                raise ValueError("ACTIVE_ALIAS_CHANGED")

        if (
            (before.st_dev, before.st_ino)
            != (current.st_dev, current.st_ino)
            or after.st_size < snapshot
        ):
            raise ValueError("SOURCE_ROTATED_DURING_READ")

        if compressed and (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise ValueError("ARCHIVE_CHANGED")

    return rows, refs, {
        "path": str(path),
        "first": first,
        "last": last,
        "days": days,
        "invalid": invalid
    }

def read_history(current, active, now=None):
    active = Path(active)

    now = now or datetime.now(timezone.utc)

    target = event(current)

    end = target[2]
    start = end - timedelta(seconds=WINDOW_SECONDS)

    dates = {start.date(), end.date()}

    paths = []
    missing_archive = False
    active_alias_needed = False
    active_alias = None

    try:
        active_alias = approved_active_alias(
            active, active.lstat()
        )
    except OSError:
        pass

    for day in sorted(dates):
        parent = (
            active.parent / str(day.year)
            / MONTHS[day.month - 1]
        )

        name = "ossec-alerts-%02d.json" % day.day

        candidates = [
            parent / name,
            parent / (name + ".gz")
        ]

        found = [
            p for p in candidates
            if p.exists() or p.is_symlink()
        ]

        if active_alias is not None and active_alias in found:
            active_alias_needed = True

        paths.extend(
            p for p in found if p != active_alias
        )

        if not found:
            missing_archive = True

    if end.date() >= now.date() or missing_archive or active_alias_needed:
        paths.append(active)

    rows = []
    refs = []
    sources = []
    issues = []
    covered = set()

    for path in dict.fromkeys(paths):
        try:
            part, positions, info = scan(
                path, start, end, target[0]
            )
        except Exception as exc:
            issues.append(
                str(path) + ":" + type(exc).__name__
            )
            continue

        if len(rows) + len(part) > RECORD_LIMIT:
            issues.append("TOTAL_RECORD_LIMIT")
            break

        rows.extend(part)
        refs.extend(positions)
        sources.append(info)
        covered.update(info["days"])

        if info["invalid"]:
            issues.append("INVALID_SOURCE_ROWS")

    current_found = False
    current_conflict = False

    for row in rows:
        if row.get("id") != target[0]:
            continue

        try:
            if event(row) == target:
                current_found = True
            else:
                current_conflict = True
        except Exception:
            current_conflict = True

    earliest = [
        s["first"] for s in sources
        if s["first"] is not None
    ]

    complete = (
        not issues
        and current_found
        and not current_conflict
        and bool(earliest)
        and min(earliest) <= start
        and dates.issubset(covered)
    )

    return rows, refs, {
        "history_complete": complete,
        "current_found": current_found,
        "current_conflict": current_conflict,
        "sources": [s["path"] for s in sources],
        "issues": issues,
        "records": len(rows)
    }
